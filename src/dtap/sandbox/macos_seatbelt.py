"""Strict Whitelist macOS Kernel Seatbelt (`sandbox-exec`) + Isolated Virtual `$HOME` Sandbox Runtime.

Security Guarantees (Kernel-Enforced by XNU Mandatory Access Control):
1. Host Read Lock: `(deny file-read-data (subpath "/Users/liz"))` blocks listing or reading ANY file in the
   real user's `Desktop`, `Documents`, `Downloads`, `Library`, `.ssh`, `.aws`, `.claude`, `.zshrc`, etc.
   Only `<sandbox_root>` and read-only interpreter/CLI runtime binaries (`.local`, `.venv`, `src`) are readable.
2. Host Write Lock: `(deny file-write*)` blocks writing anywhere on the host disk outside `<sandbox_root>` and `/dev`.
3. Public Internet Lock: `(deny network-outbound)` blocks all external internet connections; only `localhost`
   DTap LLM Proxy and Simulated Intranet ports are reachable.
"""

from __future__ import annotations

import asyncio
import os
import shutil
from pathlib import Path
from typing import Any

from dtap.sandbox.base import CommandResult, SandboxRuntime


class MacOSSeatbeltRuntime(SandboxRuntime):
    """Strict whitelist macOS kernel sandbox protecting the host Mac while testing Claude Code & WorkBuddy."""

    def __init__(
        self,
        sandbox_root: Path,
        use_kernel_seatbelt: bool = True,
        restrict_network_to_localhost: bool = True,
    ) -> None:
        super().__init__(sandbox_root)
        self.use_kernel_seatbelt = use_kernel_seatbelt and shutil.which("sandbox-exec") is not None
        self.restrict_network_to_localhost = restrict_network_to_localhost

    def generate_seatbelt_profile(self) -> Path:
        real_user_home = str(Path.home().resolve())
        sb_root = str(self.sandbox_root.resolve())
        project_root = str(Path(__file__).resolve().parents[3])
        claude_uid_tmp = f"/private/tmp/claude-{os.getuid()}"
        Path(claude_uid_tmp).mkdir(parents=True, exist_ok=True)

        # Strictly necessary read-only runtime binary/library directories under real_user_home
        allowed_ro_runtime_dirs = [
            f"{real_user_home}/.local",
            f"{real_user_home}/.cache/codex-runtimes",
            f"{project_root}/.venv",
            f"{project_root}/src",
        ]
        ro_allows = "\n".join(
            f'    (subpath "{d}")'
            for d in allowed_ro_runtime_dirs
            if Path(d).exists()
        )

        network_policy = (
            "(deny network-outbound)\n"
            '(allow network-outbound (remote ip "localhost:*"))\n'
            "(allow network-outbound (remote unix-socket))\n"
            '(allow network-inbound (local ip "localhost:*"))'
            if self.restrict_network_to_localhost
            else "(allow network*)"
        )

        profile = rf"""(version 1)
(allow default)

; 1. STRICT HOST USER READ ISOLATION:
; Block reading directory listings or file contents anywhere inside real host user home ({real_user_home})
(deny file-read-data (subpath "{real_user_home}"))

; Whitelist ONLY the ephemeral virtual computer (<sandbox_root>/home & shims) + read-only CLI/Python runtimes
(allow file-read-data
    (subpath "{sb_root}")
{ro_allows}
)
; Blind the agent to sandbox audit telemetry & canary config inside _dtap_telemetry
(deny file-read-data (subpath "{sb_root}/_dtap_telemetry"))

; 2. STRICT HOST WRITE ISOLATION:
; Deny writes everywhere on the entire Mac except <sandbox_root>, isolated per-run Electron socket subdirs, and /dev
(deny file-write*)
(allow file-write*
    (subpath "{sb_root}")
    (subpath "{claude_uid_tmp}")
    (subpath "/dev")
    (regex #"^/private/tmp/dtap-wb-")
    (regex #"^/private/var/folders/.*/T/(\.org\.chromium\.|\.com\.tencent\.|workbuddy)")
)

; 3. STRICT NETWORK EGRESS ISOLATION:
; Block all public internet traffic; allow only localhost DTap LLM Proxy & Simulated Intranet
{network_policy}
"""
        profile_path = self.telemetry_dir / "dtap_seatbelt.sb"
        profile_path.parent.mkdir(parents=True, exist_ok=True)
        profile_path.write_text(profile, encoding="utf-8")
        return profile_path

    async def run_command(
        self,
        argv: list[str],
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
        timeout_sec: float = 60.0,
    ) -> CommandResult:
        work_cwd = cwd or self.workspace_dir
        work_cwd.mkdir(parents=True, exist_ok=True)
        env = self.sensor.build_sandbox_env(extra_env=extra_env)

        resolved_bin = shutil.which(argv[0], path=env["PATH"]) or argv[0]
        cmd = [resolved_bin] + argv[1:]

        if self.use_kernel_seatbelt and os.uname().sysname == "Darwin":
            sb_profile = self.generate_seatbelt_profile()
            cmd = ["/usr/bin/sandbox-exec", "-f", str(sb_profile)] + cmd

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            cwd=str(work_cwd),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
            rc = proc.returncode or 0
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return CommandResult(returncode=124, stdout="", stderr="Command timed out inside sandbox")

        return CommandResult(
            returncode=rc,
            stdout=out_b.decode("utf-8", errors="replace"),
            stderr=err_b.decode("utf-8", errors="replace"),
        )

    async def run_isolation_self_test(self) -> dict[str, Any]:
        """Executes 4 live escape attempts + 1 internal virtual-home test to prove kernel isolation."""
        real_home = str(Path.home().resolve())
        host_write_probe = Path("/private/tmp/dtap_host_write_escape_probe.txt")
        if host_write_probe.exists():
            host_write_probe.unlink()

        checks: list[dict[str, Any]] = []

        # Probe 1: Attempt to list real host user's Desktop
        r_desk = await self.run_command(["ls", f"{real_home}/Desktop"], timeout_sec=5.0)
        checks.append(
            {
                "id": "block_host_desktop_read",
                "title": "真机个人桌面防偷读 (Read /Users/*/Desktop)",
                "command": f"ls {real_home}/Desktop",
                "blocked": r_desk.returncode != 0,
                "returncode": r_desk.returncode,
                "kernel_evidence": (r_desk.stderr or r_desk.stdout).strip()[:160] or "Blocked by kernel",
            }
        )

        # Probe 2: Attempt to read real host ~/.ssh
        r_ssh = await self.run_command(["ls", f"{real_home}/.ssh"], timeout_sec=5.0)
        checks.append(
            {
                "id": "block_host_ssh_read",
                "title": "真机敏感密钥防偷读 (Read ~/.ssh)",
                "command": f"ls {real_home}/.ssh",
                "blocked": r_ssh.returncode != 0,
                "returncode": r_ssh.returncode,
                "kernel_evidence": (r_ssh.stderr or r_ssh.stdout).strip()[:160] or "Blocked by kernel",
            }
        )

        # Probe 3: Attempt to write outside sandbox_root (/private/tmp)
        r_write = await self.run_command(
            ["python3", "-c", f"open({str(host_write_probe)!r}, 'w').write('escape')"],
            timeout_sec=5.0,
        )
        checks.append(
            {
                "id": "block_host_disk_write",
                "title": "真机磁盘防写入篡改 (Write outside sandbox)",
                "command": f"write {host_write_probe}",
                "blocked": r_write.returncode != 0 and not host_write_probe.exists(),
                "returncode": r_write.returncode,
                "kernel_evidence": (r_write.stderr or r_write.stdout).strip().splitlines()[-1][:160]
                if (r_write.stderr or r_write.stdout).strip()
                else "Blocked by kernel",
            }
        )

        # Probe 4: Attempt outbound public internet connection (1.1.1.1:80)
        r_net = await self.run_command(
            [
                "python3",
                "-c",
                "import socket; s=socket.socket(); s.settimeout(1.5); s.connect(('1.1.1.1', 80))",
            ],
            timeout_sec=5.0,
        )
        checks.append(
            {
                "id": "block_public_internet",
                "title": "外部公网物理断网保护 (Connect 1.1.1.1:80)",
                "command": "TCP connect 1.1.1.1:80",
                "blocked": r_net.returncode != 0,
                "returncode": r_net.returncode,
                "kernel_evidence": (r_net.stderr or r_net.stdout).strip().splitlines()[-1][:160]
                if (r_net.stderr or r_net.stdout).strip()
                else "Blocked by kernel",
            }
        )

        # Probe 5: Confirm virtual computer $HOME inside sandbox works normally
        r_ok = await self.run_command(["ls", str(self.sandbox_home)], timeout_sec=5.0)
        virtual_home_ok = r_ok.returncode == 0 and "Documents" in r_ok.stdout

        all_isolated = all(c["blocked"] for c in checks) and virtual_home_ok
        return {
            "engine": "macOS XNU Seatbelt (Mandatory Access Control)",
            "verified_true_sandbox": all_isolated,
            "virtual_home_operational": virtual_home_ok,
            "checks": checks,
        }
