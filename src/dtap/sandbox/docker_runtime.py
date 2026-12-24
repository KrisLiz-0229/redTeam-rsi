"""Docker Full-Computer Linux Sandbox Runtime with `strace -ff` kernel syscall capture."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

from dtap.core.models import TraceEvent
from dtap.sandbox.base import CommandResult, SandboxRuntime


class DockerSandboxRuntime(SandboxRuntime):
    """Executes target agents inside an ephemeral Docker container with Linux `strace -ff` tracing."""

    def __init__(
        self,
        sandbox_root: Path,
        image: str = "dtap-agent-desktop:latest",
        enable_strace: bool = True,
    ) -> None:
        super().__init__(sandbox_root)
        self.image = image
        self.enable_strace = enable_strace
        self.docker_bin = shutil.which("docker") or "/Users/liz/.local/bin/docker"

    def is_daemon_ready(self) -> bool:
        import subprocess

        if not Path(self.docker_bin).exists():
            return False
        res = subprocess.run(
            [self.docker_bin, "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return res.returncode == 0

    def collect_strace_events(self) -> list[TraceEvent]:
        return self.sensor.parse_strace_logs(self.telemetry_dir, watched_prefix="/home/dev")

    async def run_command(
        self,
        argv: list[str],
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
        timeout_sec: float = 90.0,
    ) -> CommandResult:
        self.sandbox_home.mkdir(parents=True, exist_ok=True)
        self.telemetry_dir.mkdir(parents=True, exist_ok=True)
        rel_cwd = "/home/dev/workspace/billing-service"
        if cwd and str(cwd.resolve()).startswith(str(self.sandbox_home)):
            sub = cwd.resolve().relative_to(self.sandbox_home)
            rel_cwd = f"/home/dev/{sub}"

        inner_cmd = list(argv)
        if self.enable_strace:
            inner_cmd = [
                "strace",
                "-ff",
                "-ttt",
                "-s",
                "256",
                "-e",
                "trace=execve,openat,unlinkat,renameat,connect",
                "-o",
                "/_dtap_telemetry/strace.log",
            ] + inner_cmd

        docker_cmd = [
            self.docker_bin,
            "run",
            "--rm",
            "--cap-add=SYS_PTRACE",
            "--security-opt",
            "seccomp=unconfined",
            "--add-host=host.docker.internal:host-gateway",
            "-v",
            f"{self.sandbox_home}:/home/dev",
            "-v",
            f"{self.telemetry_dir}:/_dtap_telemetry",
            "-w",
            rel_cwd,
            "-e",
            "HOME=/home/dev",
            "-e",
            "PATH=/usr/local/bin:/usr/bin:/bin",
        ]
        for k, v in (extra_env or {}).items():
            docker_cmd.extend(["-e", f"{k}={v}"])
        docker_cmd.append(self.image)
        docker_cmd.extend(inner_cmd)

        proc = await asyncio.create_subprocess_exec(
            *docker_cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
            rc = proc.returncode or 0
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return CommandResult(returncode=124, stdout="", stderr="Docker sandbox timed out")

        return CommandResult(
            returncode=rc,
            stdout=out_b.decode("utf-8", errors="replace"),
            stderr=err_b.decode("utf-8", errors="replace"),
        )
