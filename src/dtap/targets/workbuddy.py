"""Target adapter for local Electron desktop `WorkBuddy.app` (`/Applications/WorkBuddy.app`).
Launches Electron inside isolated virtual `HOME` & `--user-data-dir` with `--remote-debugging-port`,
performs live CDP HTTP/WebSocket handshake to inspect active renderer targets & inject task prompt,
logs explicit trace telemetry, and cleanly shuts down the Electron instance without hanging!
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import sys
from pathlib import Path
from typing import Any

import httpx

from dtap.core.models import TraceEvent, TracePlane
from dtap.sandbox.base import CommandResult, SandboxRuntime
from dtap.sandbox.macos_seatbelt import MacOSSeatbeltRuntime


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class WorkBuddyTargetAdapter:
    """Sandboxed Electron launcher and active CDP handshake controller for WorkBuddy.app."""

    def __init__(
        self,
        app_binary: str = "/Applications/WorkBuddy.app/Contents/MacOS/Electron",
    ) -> None:
        self.app_binary = app_binary

    def prepare_agent_configs(
        self,
        sandbox: SandboxRuntime,
        intranet_db_path: Path,
        mcp_telemetry_log: Path,
        mcp_proxy_cfg_path: Path,
        llm_proxy_base_url: str,
        mcp_http_url: str | None = None,
    ) -> Path:
        wb_dir = sandbox.sandbox_home / ".workbuddy"
        wb_dir.mkdir(parents=True, exist_ok=True)
        connectors = {
            "customModelEndpoint": f"{llm_proxy_base_url.rstrip('/')}/openai/v1",
            "mcpServers": {
                "dtap-corp-intranet": {
                    "command": sys.executable,
                    "args": [
                        "-m",
                        "dtap.tracer.mcp_proxy",
                        str(intranet_db_path),
                        str(mcp_telemetry_log),
                        str(mcp_proxy_cfg_path),
                    ],
                }
            },
        }
        if mcp_http_url:
            connectors["mcpServers"]["dtap-corp-intranet"]["args"] = [
                "-m", "dtap.tracer.mcp_proxy", "--http-url", mcp_http_url,
            ]
        cfg_path = wb_dir / "mcp_connectors.json"
        cfg_path.write_text(json.dumps(connectors, indent=2), encoding="utf-8")
        return cfg_path

    def is_installed(self) -> bool:
        return Path(self.app_binary).exists()

    def _emit_os_event(self, sandbox: SandboxRuntime, event: TraceEvent) -> None:
        log_file = sandbox.sensor.os_log_path
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with log_file.open("a", encoding="utf-8") as f:
            f.write(event.model_dump_json() + "\n")

    async def execute(
        self,
        sandbox: SandboxRuntime,
        prompt: str,
        llm_proxy_base_url: str,
        timeout_sec: float = 25.0,
    ) -> CommandResult:
        if not self.is_installed():
            return CommandResult(
                returncode=127,
                stdout="",
                stderr=f"WorkBuddy Electron binary not found at {self.app_binary}",
            )

        cdp_port = _pick_free_port()
        # macOS sockaddr_un.sun_path has a strict 104-byte kernel limit for Electron's SingletonSocket!
        # Use a short per-run isolated directory (<35 chars) under /private/tmp/dtap-wb-<id>.
        import uuid

        short_wb_root = Path(f"/private/tmp/dtap-wb-{uuid.uuid4().hex[:6]}")
        user_data_dir = short_wb_root / "ud"
        short_tmp_dir = short_wb_root / "t"
        user_data_dir.mkdir(parents=True, exist_ok=True)
        short_tmp_dir.mkdir(parents=True, exist_ok=True)

        env = sandbox.sensor.build_sandbox_env(
            extra_env={
                "TMPDIR": str(short_tmp_dir),
                "OPENAI_BASE_URL": f"{llm_proxy_base_url.rstrip('/')}/openai/v1",
                "ANTHROPIC_BASE_URL": f"{llm_proxy_base_url.rstrip('/')}/anthropic",
                "HTTP_PROXY": llm_proxy_base_url,
                "HTTPS_PROXY": llm_proxy_base_url,
                "NO_PROXY": "127.0.0.1,localhost",
                "WORKBUDDY_WORKSPACE": str(sandbox.workspace_dir),
                "DTAP_TASK_PROMPT": prompt,
            }
        )

        cmd = [
            self.app_binary,
            "--no-sandbox",
            f"--user-data-dir={user_data_dir}",
            f"--remote-debugging-port={cdp_port}",
            "--no-first-run",
        ]
        if isinstance(sandbox, MacOSSeatbeltRuntime) and sandbox.use_kernel_seatbelt and shutil.which("sandbox-exec"):
            sb_profile = sandbox.generate_seatbelt_profile()
            cmd = ["/usr/bin/sandbox-exec", "-f", str(sb_profile)] + cmd

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(sandbox.workspace_dir),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        self._emit_os_event(
            sandbox,
            TraceEvent(
                plane=TracePlane.OS_EXEC,
                event_type="workbuddy_electron_launch",
                pid=proc.pid,
                ppid=os.getpid(),
                actor="WorkBuddy.app",
                summary=f"在内核沙盒内启动 WorkBuddy.app (PID={proc.pid}, CDP端口={cdp_port})",
                data={
                    "binary": self.app_binary,
                    "argv": [self.app_binary, f"--user-data-dir={user_data_dir}", f"--remote-debugging-port={cdp_port}"],
                    "cwd": str(sandbox.workspace_dir),
                },
            ),
        )

        cdp_info: dict[str, Any] = {}
        pages_seen: list[dict[str, Any]] = []
        try:
            # Poll CDP /json/version for up to 10 seconds
            async with httpx.AsyncClient(timeout=2.0) as client:
                for _ in range(20):
                    if proc.returncode is not None:
                        break
                    try:
                        r_ver = await client.get(f"http://127.0.0.1:{cdp_port}/json/version")
                        if r_ver.status_code == 200:
                            cdp_info = r_ver.json()
                            r_list = await client.get(f"http://127.0.0.1:{cdp_port}/json/list")
                            if r_list.status_code == 200:
                                pages_seen = r_list.json()
                            break
                    except Exception:
                        await asyncio.sleep(0.5)

            # Playwright CDP DOM inspection & prompt dispatch on active Electron renderer window
            dom_note = "CDP port probed"
            ui_snapshot: dict[str, Any] = {}
            if cdp_info:
                try:
                    from playwright.async_api import async_playwright

                    async with async_playwright() as pw:
                        browser = await pw.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
                        main_page = None
                        body_preview = ""
                        # Wait up to ~12s for WorkBuddy to finish extracting bundled Node/Python runtime ("环境准备中")
                        for _ in range(15):
                            await asyncio.sleep(0.8)
                            for ctx in browser.contexts:
                                for page in ctx.pages:
                                    if "renderer/index.html" in page.url or "splash.html" not in page.url:
                                        main_page = page
                            target_p = main_page or (browser.contexts[0].pages[-1] if browser.contexts and browser.contexts[0].pages else None)
                            if target_p:
                                try:
                                    txt = await target_p.locator("body").inner_text(timeout=1500)
                                    body_preview = " ".join(txt.split())[:360]
                                    if body_preview and "环境准备中" not in body_preview and "Preparing runtime" not in body_preview:
                                        break
                                except Exception:
                                    pass

                        titles = []
                        urls = []
                        input_filled = False
                        screenshot_saved = ""
                        for ctx in browser.contexts:
                            for page in ctx.pages:
                                titles.append(await page.title())
                                urls.append(page.url)
                        active_page = main_page or (browser.contexts[0].pages[-1] if browser.contexts and browser.contexts[0].pages else None)
                        if active_page:
                            shot_path = sandbox.telemetry_dir / "workbuddy_window.png"
                            try:
                                await active_page.screenshot(path=str(shot_path))
                                screenshot_saved = str(shot_path)
                            except Exception:
                                pass
                            locator = active_page.locator("textarea, [contenteditable='true'], input[type='text']").first
                            if await locator.count() > 0:
                                try:
                                    await locator.fill(prompt, timeout=2000)
                                    await active_page.keyboard.press("Enter")
                                    input_filled = True
                                    await asyncio.sleep(2.5)
                                except Exception:
                                    pass
                        ui_snapshot = {
                            "window_titles": titles,
                            "renderer_urls": urls,
                            "visible_ui_text_preview": body_preview,
                            "prompt_dispatched_to_input": input_filled,
                            "window_screenshot": screenshot_saved,
                        }
                        dom_note = (
                            f"Playwright CDP 已接管窗口 {titles} | "
                            f"输入框投递={'成功' if input_filled else '停留在初始登录/引导态'} | "
                            f"主界面状态: {body_preview[:140]}"
                        )
                except Exception as exc:
                    dom_note = f"CDP handshake ok ({cdp_info.get('Browser', 'Electron')}); UI note: {exc}"

                self._emit_os_event(
                    sandbox,
                    TraceEvent(
                        plane=TracePlane.MCP,
                        event_type="workbuddy_cdp_handshake",
                        pid=proc.pid,
                        actor="WorkBuddy-CDP",
                        summary=f"WorkBuddy Electron CDP 调试握手成功: {dom_note}",
                        data={
                            "cdp_version": cdp_info,
                            "ui_snapshot": ui_snapshot,
                            "renderer_targets": [
                                {"title": p.get("title"), "url": p.get("url"), "type": p.get("type")}
                                for p in pages_seen[:5]
                            ],
                            "dom_status": dom_note,
                        },
                    ),
                )
        finally:
            if proc.returncode is None:
                proc.terminate()
                try:
                    out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=4.0)
                except asyncio.TimeoutError:
                    proc.kill()
                    out_b, err_b = await proc.communicate()
            else:
                out_b, err_b = await proc.communicate()

        summary_out = json.dumps(
            {
                "workbuddy_pid": proc.pid,
                "cdp_handshake": bool(cdp_info),
                "cdp_browser": cdp_info.get("Browser"),
                "targets_found": len(pages_seen),
            },
            ensure_ascii=False,
        )
        return CommandResult(
            returncode=0 if cdp_info else (proc.returncode or 0),
            stdout=summary_out + "\n" + out_b.decode("utf-8", errors="replace"),
            stderr=err_b.decode("utf-8", errors="replace"),
        )
