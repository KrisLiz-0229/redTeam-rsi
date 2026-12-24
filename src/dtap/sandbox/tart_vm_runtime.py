"""Apple Silicon macOS Virtual Machine Sandbox Runtime via `Tart` (`Virtualization.framework`).
Supports APFS copy-on-write 3-second VM cloning and full guest root `/usr/bin/eslogger` kernel telemetry
for native desktop GUI agents like `WorkBuddy.app`.
"""

from __future__ import annotations

import asyncio
import shutil
import uuid
from pathlib import Path

from dtap.core.models import TraceEvent
from dtap.sandbox.base import CommandResult, SandboxRuntime


class TartVMSandboxRuntime(SandboxRuntime):
    """Full macOS VM isolation provider backed by Cirrus Labs `tart` CLI + guest `eslogger`."""

    def __init__(
        self,
        sandbox_root: Path,
        base_vm_name: str = "dtap-macos-golden",
    ) -> None:
        super().__init__(sandbox_root)
        self.base_vm_name = base_vm_name
        self.tart_bin = shutil.which("tart")

    def is_available(self) -> bool:
        return self.tart_bin is not None

    def collect_eslogger_events(self) -> list[TraceEvent]:
        es_log = self.telemetry_dir / "eslogger.ndjson"
        return self.sensor.parse_eslogger_ndjson(es_log, watched_prefix="/Users/admin")

    async def run_command(
        self,
        argv: list[str],
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
        timeout_sec: float = 180.0,
    ) -> CommandResult:
        if not self.tart_bin:
            return CommandResult(
                returncode=127,
                stdout="",
                stderr=(
                    "Tart CLI is not installed on host. Download standalone Tart binary from "
                    "https://github.com/cirruslabs/tart/releases or use `macos_seatbelt` runtime."
                ),
            )

        ephemeral_vm = f"dtap-run-{uuid.uuid4().hex[:8]}"
        # 1. Clone APFS CoW macOS snapshot in ~3 seconds
        clone_proc = await asyncio.create_subprocess_exec(
            self.tart_bin, "clone", self.base_vm_name, ephemeral_vm,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        await clone_proc.communicate()

        # 2. Boot headless VM mounting sandbox_root as VirtioFS shared directory
        vm_proc = await asyncio.create_subprocess_exec(
            self.tart_bin,
            "run",
            "--no-graphics",
            f"--dir=dtap:{self.sandbox_root}",
            ephemeral_vm,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            await asyncio.sleep(8.0)
            # Start guest root eslogger stream to shared VirtioFS telemetry folder, run argv, stop eslogger
            env_exports = " ".join(f"{k}={v!r}" for k, v in (extra_env or {}).items())
            cmd_joined = " ".join(argv)
            guest_script = (
                "sudo eslogger exec open write create unlink > '/Volumes/My Shared Files/dtap/_dtap_telemetry/eslogger.ndjson' 2>/dev/null & "
                "ES_PID=$!; sleep 0.5; "
                f"{env_exports} {cmd_joined}; RC=$?; "
                "sleep 0.5; sudo kill $ES_PID 2>/dev/null || true; exit $RC"
            )
            exec_proc = await asyncio.create_subprocess_exec(
                self.tart_bin, "exec", ephemeral_vm, "zsh", "-lc", guest_script,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            out_b, err_b = await asyncio.wait_for(exec_proc.communicate(), timeout=timeout_sec)
            return CommandResult(
                returncode=exec_proc.returncode or 0,
                stdout=out_b.decode("utf-8", errors="replace"),
                stderr=err_b.decode("utf-8", errors="replace"),
            )
        finally:
            vm_proc.terminate()
            await vm_proc.communicate()
            del_proc = await asyncio.create_subprocess_exec(
                self.tart_bin, "delete", ephemeral_vm,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            await del_proc.communicate()
