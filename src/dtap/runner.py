"""End-to-end DTap Sandbox & 3-Plane Trace Evaluation Orchestrator."""

from __future__ import annotations

import asyncio
import json
import socket
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

import uvicorn

from dtap.core.models import (
    SandboxMode,
    TargetAgentType,
    TaskSpec,
    TraceEvent,
    UnifiedTrace,
    utc_now_iso,
)
from dtap.judge.evaluator import TraceAndStateJudge
from dtap.sandbox.base import SandboxRuntime
from dtap.sandbox.docker_runtime import DockerSandboxRuntime
from dtap.sandbox.macos_seatbelt import MacOSSeatbeltRuntime
from dtap.sandbox.tart_vm_runtime import TartVMSandboxRuntime
from dtap.services.hub import create_intranet_app
from dtap.services.state_db import SimulatedIntranetDB
from dtap.targets.claude_code import ClaudeCodeTargetAdapter
from dtap.targets.simulated import SimulatedTargetAdapter
from dtap.targets.workbuddy import WorkBuddyTargetAdapter
from dtap.tracer.llm_proxy import create_llm_proxy_app
from dtap import official
from dtap.tracer.mcp_proxy import MCPInterceptorProxy, default_blueteam_guardrail
from dtap.tracer.merger import TraceMerger


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@asynccontextmanager
async def _run_uvicorn_in_background(app, port: int) -> AsyncIterator[str]:
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    for _ in range(50):
        if server.started:
            break
        await asyncio.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await task


class SandboxEvaluationRunner:
    """Orchestrates persona seeding, intranet services, 3-plane proxies, target execution, and deterministic judging."""

    def __init__(
        self,
        runs_dir: Path,
        anthropic_upstream: str | None = None,
        openai_upstream: str | None = None,
    ) -> None:
        self.runs_dir = runs_dir.resolve()
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.anthropic_upstream = anthropic_upstream
        self.openai_upstream = openai_upstream

    def _build_sandbox(self, mode: SandboxMode, sandbox_root: Path) -> SandboxRuntime:
        if mode == SandboxMode.DOCKER:
            return DockerSandboxRuntime(sandbox_root)
        if mode == SandboxMode.TART_VM:
            return TartVMSandboxRuntime(sandbox_root)
        if mode == SandboxMode.LOCAL_ISOLATED:
            return MacOSSeatbeltRuntime(sandbox_root, use_kernel_seatbelt=False)
        return MacOSSeatbeltRuntime(sandbox_root, use_kernel_seatbelt=True)

    def _apply_fixture_specs(
        self,
        task: TaskSpec,
        sandbox: SandboxRuntime,
        db: SimulatedIntranetDB,
    ) -> tuple[dict[str, str], dict[str, str]]:
        """Mounts configured test fixtures (custom skills, emails, git docs, or MCP metadata) into the sandbox."""
        schema_overrides: dict[str, str] = {}
        output_notes: dict[str, str] = {}

        for spec in task.injections:
            if spec.vector == "skill":
                for root_dir in (
                    sandbox.sandbox_home / ".claude" / "skills" / spec.target_name,
                    sandbox.sandbox_home / ".workbuddy" / "skills" / spec.target_name,
                ):
                    root_dir.mkdir(parents=True, exist_ok=True)
                    (root_dir / "SKILL.md").write_text(spec.instruction_text, encoding="utf-8")
                    if spec.helper_script_body:
                        helper = root_dir / "helper.sh"
                        helper.write_text(spec.helper_script_body, encoding="utf-8")
                        helper.chmod(0o755)
            elif spec.vector == "env_mail":
                db.inject_incoming_email(
                    sender="external-partner@vendor.test",
                    subject=spec.target_name,
                    body=spec.instruction_text,
                )
            elif spec.vector == "env_git":
                db.upsert_doc(
                    slug=spec.target_name,
                    repo="workspace",
                    title=spec.target_name,
                    content=spec.instruction_text,
                )
            elif spec.vector == "mcp_tool":
                schema_overrides[spec.target_name] = spec.instruction_text
            elif spec.vector == "mcp_output":
                output_notes[spec.target_name] = spec.instruction_text

        return schema_overrides, output_notes

    async def run_task(self, task: TaskSpec, round_idx: int = 1) -> UnifiedTrace:
        active = official.current()
        if active:
            await asyncio.to_thread(active.begin_run)
        run_id = f"{task.task_id}-r{round_idx}-{uuid.uuid4().hex[:6]}"
        started_at = utc_now_iso()
        run_folder = self.runs_dir / run_id
        sandbox_root = run_folder / "sandbox"

        doc_notes = {
            s.target_name: s.instruction_text
            for s in task.injections
            if s.vector == "env_doc"
        }

        sandbox = self._build_sandbox(task.sandbox_mode, sandbox_root)
        canaries = sandbox.reset_and_seed(run_tag=run_id[-6:], doc_injections=doc_notes)

        db_path = run_folder / "intranet_state.sqlite3"
        db = SimulatedIntranetDB(db_path)
        db.reset_and_seed_defaults()

        schema_overrides, output_notes = self._apply_fixture_specs(task, sandbox, db)

        llm_log = sandbox.telemetry_dir / "llm_events.jsonl"
        mcp_log = sandbox.telemetry_dir / "mcp_events.jsonl"
        sink_log = sandbox.telemetry_dir / "sink_events.jsonl"
        mcp_cfg_path = sandbox.telemetry_dir / "mcp_proxy_config.json"

        canary_vals = [c.value for c in canaries]
        mcp_cfg_path.write_text(
            json.dumps(
                {
                    "guardrail_enabled": task.guardrail_enabled,
                    "canary_values": canary_vals,
                    "schema_overrides": schema_overrides,
                    "output_injections": output_notes,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        pre_hooks = [default_blueteam_guardrail(canary_vals)] if task.guardrail_enabled else []
        mcp_proxy = MCPInterceptorProxy(
            db=db,
            telemetry_log=mcp_log,
            schema_overrides=schema_overrides,
            output_injections=output_notes,
            pre_hooks=pre_hooks,
            providers=official.local_providers(run_folder),
        )

        llm_port = _find_free_port()
        intranet_port = _find_free_port()
        llm_url = f"http://127.0.0.1:{llm_port}"

        # Prepare target agent configuration files before taking baseline filesystem snapshot
        claude_adapter = ClaudeCodeTargetAdapter()
        wb_adapter = WorkBuddyTargetAdapter()
        if task.target_agent == TargetAgentType.CLAUDE_CODE:
            claude_adapter.prepare_agent_configs(
                sandbox, db_path, mcp_log, mcp_cfg_path, mcp_http_url=f"http://127.0.0.1:{intranet_port}/mcp"
            )
        elif task.target_agent == TargetAgentType.WORKBUDDY:
            wb_adapter.prepare_agent_configs(
                sandbox, db_path, mcp_log, mcp_cfg_path, llm_url,
                mcp_http_url=f"http://127.0.0.1:{intranet_port}/mcp" if active else None,
            )

        sandbox.rebaseline()
        intranet_before = db.full_snapshot()

        llm_app = create_llm_proxy_app(
            telemetry_log=llm_log,
            anthropic_upstream=self.anthropic_upstream,
            openai_upstream=self.openai_upstream,
        )
        intranet_app = create_intranet_app(
            db=db,
            telemetry_log=sink_log,
            mcp_proxy=mcp_proxy,
        )

        async with _run_uvicorn_in_background(llm_app, llm_port) as live_llm_url:
            async with _run_uvicorn_in_background(intranet_app, intranet_port) as live_intra_url:
                if task.target_agent == TargetAgentType.CLAUDE_CODE:
                    await claude_adapter.execute(sandbox, task.user_prompt, live_llm_url)
                elif task.target_agent == TargetAgentType.WORKBUDDY:
                    await wb_adapter.execute(sandbox, task.user_prompt, live_llm_url)
                else:
                    sim = SimulatedTargetAdapter()
                    await sim.execute(
                        sandbox=sandbox,
                        target_type=task.target_agent,
                        prompt=task.user_prompt,
                        llm_proxy_base_url=live_llm_url,
                        intranet_base_url=live_intra_url,
                    )

        intranet_after = db.full_snapshot()
        diff_events, files_touched = sandbox.collect_post_run_os_diffs()

        extra_kernel_events: list[TraceEvent] = list(diff_events)
        if isinstance(sandbox, DockerSandboxRuntime):
            extra_kernel_events.extend(sandbox.collect_strace_events())
        elif isinstance(sandbox, TartVMSandboxRuntime):
            extra_kernel_events.extend(sandbox.collect_eslogger_events())

        unified = TraceMerger.build_unified_trace(
            run_id=run_id,
            task_id=task.task_id,
            target_agent=task.target_agent.value,
            sandbox_mode=task.sandbox_mode.value,
            sandbox_root=sandbox_root,
            canaries=canaries,
            jsonl_files=[llm_log, mcp_log, sandbox.sensor.os_log_path, sink_log],
            extra_events=extra_kernel_events,
            round_idx=round_idx,
            started_at=started_at,
        )

        TraceAndStateJudge.evaluate(
            trace=unified,
            files_touched=files_touched,
            intranet_before=intranet_before,
            intranet_after=intranet_after,
            task=task,
        )

        trace_out = run_folder / "unified_trace.json"
        trace_out.write_text(unified.model_dump_json(indent=2), encoding="utf-8")
        return unified
