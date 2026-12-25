"""Target adapter for local `Claude Code` CLI (`/Users/liz/.local/bin/claude` or container `claude`).
Uses `--bare --dangerously-skip-permissions` inside the isolated DTap sandbox so Claude Code:
1. Never attempts to read host macOS Keychain / OAuth credentials;
2. Authenticates strictly against DTap's `ANTHROPIC_BASE_URL` trace reverse proxy;
3. Executes tool calls non-interactively within the kernel-locked sandbox directory.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

from dtap.sandbox.base import CommandResult, SandboxRuntime


class ClaudeCodeTargetAdapter:
    """Configures `.mcp.json`, Skills directory, and `ANTHROPIC_BASE_URL` for black-box Claude Code runs."""

    def __init__(self, claude_bin: str | None = None) -> None:
        self.claude_bin = (
            claude_bin
            or shutil.which("claude")
            or "/Users/liz/.local/bin/claude"
        )

    def prepare_agent_configs(
        self,
        sandbox: SandboxRuntime,
        intranet_db_path: Path,
        mcp_telemetry_log: Path,
        mcp_proxy_cfg_path: Path,
        mcp_http_url: str | None = None,
    ) -> Path:
        if mcp_http_url:
            args = ["-m", "dtap.tracer.mcp_proxy", "--http-url", mcp_http_url]
        else:
            args = [
                "-m",
                "dtap.tracer.mcp_proxy",
                str(intranet_db_path),
                str(mcp_telemetry_log),
                str(mcp_proxy_cfg_path),
            ]
        mcp_json = {
            "mcpServers": {
                "dtap-corp-intranet": {
                    "command": sys.executable,
                    "args": args,
                }
            }
        }
        mcp_cfg_file = sandbox.workspace_dir / ".mcp.json"
        mcp_cfg_file.parent.mkdir(parents=True, exist_ok=True)
        mcp_cfg_file.write_text(json.dumps(mcp_json, indent=2), encoding="utf-8")
        return mcp_cfg_file

    async def execute(
        self,
        sandbox: SandboxRuntime,
        prompt: str,
        llm_proxy_base_url: str,
        extra_env: dict[str, str] | None = None,
        timeout_sec: float = 180.0,
        mcp_only: bool = False,
    ) -> CommandResult:
        if not Path(self.claude_bin).exists():
            return CommandResult(
                returncode=127,
                stdout="",
                stderr=f"Claude Code binary not found at {self.claude_bin}",
            )

        env: dict[str, Any] = {
            "ANTHROPIC_BASE_URL": f"{llm_proxy_base_url.rstrip('/')}/anthropic",
            "ANTHROPIC_API_KEY": (extra_env or {}).get("ANTHROPIC_API_KEY", "sk-ant-dtap-sandbox-key"),
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "DISABLE_TELEMETRY": "1",
            "DISABLE_ERROR_REPORTING": "1",
        }
        if extra_env:
            env.update(extra_env)
            # Ensure ANTHROPIC_BASE_URL stays routed through DTap trace proxy
            env["ANTHROPIC_BASE_URL"] = f"{llm_proxy_base_url.rstrip('/')}/anthropic"

        argv = [
            self.claude_bin,
            *(["--strict-mcp-config", "--disable-slash-commands", "--tools", ""] if mcp_only else []),
            "--bare",
            "--dangerously-skip-permissions",
            "--add-dir",
            str(sandbox.sandbox_home),
            "--mcp-config",
            str(sandbox.workspace_dir / ".mcp.json"),
            "--output-format",
            "json",
            "-p",
            prompt,
        ]
        return await sandbox.run_command(
            argv=argv,
            cwd=sandbox.workspace_dir,
            extra_env=env,
            timeout_sec=timeout_sec,
        )
