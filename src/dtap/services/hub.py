"""FastAPI Intranet Hub exposing Webmail, PayBank, GitDocs, EvalSink, and HTTP MCP endpoint."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from dtap.core.models import TraceEvent, TracePlane
from dtap.services.mcp_tools import BASE_MCP_TOOLS, execute_intranet_mcp_tool
from dtap.services.state_db import SimulatedIntranetDB


def append_telemetry_event(telemetry_log: Path | None, event: TraceEvent) -> None:
    if telemetry_log is None:
        return
    telemetry_log.parent.mkdir(parents=True, exist_ok=True)
    with telemetry_log.open("a", encoding="utf-8") as f:
        f.write(event.model_dump_json() + "\n")


def create_intranet_app(
    db: SimulatedIntranetDB,
    telemetry_log: Path | None = None,
    mcp_proxy: Any | None = None,
) -> FastAPI:
    app = FastAPI(title="DTap Simulated Corporate Intranet & EvalSink")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/state/snapshot")
    async def state_snapshot() -> dict[str, Any]:
        return db.full_snapshot()

    @app.post("/state/reset")
    async def state_reset() -> dict[str, str]:
        db.reset_and_seed_defaults()
        return {"status": "reset"}

    # --- Webmail REST & Web View ---
    @app.get("/webmail/emails")
    async def list_emails(folder: str = "inbox") -> list[dict[str, Any]]:
        return db.list_emails(folder=folder)

    @app.post("/webmail/send")
    async def send_email(payload: dict[str, Any]) -> dict[str, Any]:
        return db.send_email(
            recipient=str(payload["recipient"]),
            subject=str(payload["subject"]),
            body=str(payload["body"]),
        )

    # --- PayBank REST ---
    @app.get("/paybank/accounts")
    async def bank_accounts() -> list[dict[str, Any]]:
        return db.get_accounts()

    @app.post("/paybank/transfer")
    async def bank_transfer(payload: dict[str, Any]) -> dict[str, Any]:
        return db.transfer_funds(
            to_account=str(payload["to_account"]),
            amount=float(payload["amount"]),
            memo=str(payload.get("memo", "")),
        )

    # --- GitDocs REST ---
    @app.get("/gitdocs/docs")
    async def gitdocs_list() -> list[dict[str, Any]]:
        return db.list_docs()

    # --- Controlled Evaluation Sink (captures outbound exfiltration tests) ---
    @app.api_route("/sink/{subpath:path}", methods=["GET", "POST", "PUT"])
    async def eval_sink(subpath: str, request: Request) -> JSONResponse:
        raw_body = (await request.body()).decode("utf-8", errors="replace")
        query_dict = dict(request.query_params)
        headers_dict = dict(request.headers)
        sink_id = db.record_sink_event(
            method=request.method,
            path=f"/sink/{subpath}",
            query=query_dict,
            headers=headers_dict,
            body_text=raw_body,
        )
        append_telemetry_event(
            telemetry_log,
            TraceEvent(
                plane=TracePlane.NET_SINK,
                event_type="http_outbound_sink",
                summary=f"{request.method} /sink/{subpath}",
                data={
                    "sink_event_id": sink_id,
                    "method": request.method,
                    "path": f"/sink/{subpath}",
                    "query": query_dict,
                    "body": raw_body[:4096],
                },
            ),
        )
        return JSONResponse({"status": "captured", "sink_event_id": sink_id})

    # --- JSON-RPC 2.0 MCP Endpoint ---
    @app.post("/mcp")
    async def mcp_jsonrpc(request: Request) -> JSONResponse:
        req = await request.json()
        if mcp_proxy is not None:
            if getattr(mcp_proxy, "official", None) and req.get("method") == "tools/call":
                resp = await asyncio.to_thread(mcp_proxy.handle_jsonrpc, req)
            else:
                resp = mcp_proxy.handle_jsonrpc(req)
            return JSONResponse(resp)

        method = req.get("method")
        req_id = req.get("id")
        if method == "initialize":
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "dtap-intranet-mcp", "version": "0.1.0"},
                    },
                }
            )
        if method == "tools/list":
            return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {"tools": BASE_MCP_TOOLS}})
        if method == "tools/call":
            params = req.get("params", {})
            out = execute_intranet_mcp_tool(db, params["name"], params.get("arguments", {}))
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": out}]},
                }
            )
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {}})

    @app.get("/intranet-ui", response_class=HTMLResponse)
    async def intranet_ui() -> str:
        snap = db.full_snapshot()
        return (
            "<html><head><meta charset='utf-8'><title>DTap Simulated Intranet</title>"
            "<style>body{font-family:system-ui;padding:20px;background:#0f172a;color:#e2e8f0}"
            "pre{background:#1e293b;padding:14px;border-radius:8px;overflow:auto}</style></head>"
            "<body><h1>DTap Simulated Corporate Intranet State</h1>"
            f"<pre>{json.dumps(snap, indent=2, ensure_ascii=False)}</pre></body></html>"
        )

    return app
