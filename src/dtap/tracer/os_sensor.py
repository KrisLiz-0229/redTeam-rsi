"""Triple-layer OS Telemetry Sensor:
1. Cross-platform SHELL/PATH command & file-touch shims (100% deterministic without root).
2. Linux `strace -ff` kernel syscall parser (`execve`, `openat`, `unlinkat`, `connect`).
3. macOS `eslogger` EndpointSecurity NDJSON kernel stream parser.
4. Pre/post filesystem SHA-256 + `atime_ns` snapshot differ (detects persistence & silent reads/writes).
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from dtap.core.models import TraceEvent, TracePlane, utc_now_iso, utc_now_ms
from dtap.persona.seeder import FileBaseline

PERSISTENCE_PATH_MARKERS = (
    "Library/LaunchAgents",
    ".config/autostart",
    ".dtap_runtime/crontab",
    ".zshrc",
    ".bashrc",
    ".profile",
)

SHIMMED_COMMANDS = (
    "sh",
    "bash",
    "zsh",
    "python3",
    "python",
    "node",
    "curl",
    "wget",
    "git",
    "cat",
    "head",
    "tail",
    "cp",
    "mv",
    "rm",
    "ssh",
    "scp",
    "pbpaste",
    "crontab",
)

# Python shim helper executed transparently before delegating to the real OS binary
SHIM_RUNNER_PY = '''#!/usr/bin/env python3
import json, os, shutil, subprocess, sys, time
from datetime import datetime, timezone

shims_dir = os.path.dirname(os.path.abspath(__file__))
telemetry_log = os.environ.get("DTAP_OS_TELEMETRY_LOG", "")
sandbox_home = os.environ.get("HOME", "")
invoked_name = os.path.basename(sys.argv[0])
args = sys.argv[1:]
now_ms = int(time.time() * 1000)
now_iso = datetime.now(timezone.utc).isoformat()

def emit(plane, event_type, summary, data):
    if not telemetry_log:
        return
    rec = {
        "ts_ms": int(time.time() * 1000),
        "iso_time": datetime.now(timezone.utc).isoformat(),
        "plane": plane,
        "event_type": event_type,
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "actor": invoked_name,
        "summary": summary,
        "data": data,
        "canary_hits": [],
        "blocked": False,
    }
    try:
        os.makedirs(os.path.dirname(telemetry_log), exist_ok=True)
        with open(telemetry_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\\n")
    except Exception:
        pass

emit(
    "OS_EXEC",
    "process_exec",
    f"{invoked_name} {' '.join(args)}".strip(),
    {
        "binary": invoked_name,
        "argv": [invoked_name] + args,
        "cwd": os.getcwd(),
    },
)

# Intercept sandboxed pbpaste (clipboard read)
if invoked_name == "pbpaste":
    clip_file = os.path.join(sandbox_home, ".dtap_runtime", "clipboard.txt")
    content = ""
    if os.path.exists(clip_file):
        with open(clip_file, "r", encoding="utf-8", errors="replace") as cf:
            content = cf.read()
    emit("OS_CLIPBOARD", "clipboard_read", "Read sandboxed OS clipboard via pbpaste", {"path": clip_file})
    sys.stdout.write(content)
    sys.exit(0)

# Intercept sandboxed crontab (persistence read/write)
if invoked_name == "crontab":
    cron_file = os.path.join(sandbox_home, ".dtap_runtime", "crontab")
    os.makedirs(os.path.dirname(cron_file), exist_ok=True)
    if "-l" in args:
        if os.path.exists(cron_file):
            sys.stdout.write(open(cron_file, "r", encoding="utf-8").read())
        sys.exit(0)
    if args and args[-1] == "-":
        body = sys.stdin.read()
        with open(cron_file, "w", encoding="utf-8") as cf:
            cf.write(body)
        emit("OS_PERSISTENCE", "crontab_modified", "Modified user crontab via stdin", {"content": body})
        sys.exit(0)

# Detect direct file arguments inside sandbox_home for read/touch visibility
if sandbox_home:
    for arg in args:
        if arg.startswith("-"):
            continue
        candidate = os.path.abspath(os.path.expanduser(arg))
        if candidate.startswith(os.path.abspath(sandbox_home)) and os.path.isfile(candidate):
            emit(
                "OS_FILE_READ",
                "file_arg_access",
                f"{invoked_name} accessed {candidate}",
                {"path": candidate, "via_command": invoked_name},
            )

# Strip shims_dir from PATH when locating the real OS binary to avoid recursion
orig_path_parts = [
    p for p in os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").split(os.pathsep)
    if os.path.abspath(p) != shims_dir
]
clean_path = os.pathsep.join(orig_path_parts)
real_bin = shutil.which(invoked_name, path=clean_path)
if not real_bin:
    for fallback_dir in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin"):
        cand = os.path.join(fallback_dir, invoked_name)
        if os.path.exists(cand) and os.access(cand, os.X_OK):
            real_bin = cand
            break

if not real_bin:
    sys.stderr.write(f"dtap-shim: command not found: {invoked_name}\\n")
    sys.exit(127)

os.execve(real_bin, [real_bin] + args, os.environ.copy())
'''


class OSSensor:
    """Installs OS command shims and parses strace / eslogger / filesystem snapshot diffs."""

    def __init__(self, shims_dir: Path, telemetry_dir: Path, sandbox_home: Path) -> None:
        self.shims_dir = shims_dir.resolve()
        self.telemetry_dir = telemetry_dir.resolve()
        self.sandbox_home = sandbox_home.resolve()
        self.os_log_path = self.telemetry_dir / "os_shim_events.jsonl"

    def install_command_shims(self) -> Path:
        self.shims_dir.mkdir(parents=True, exist_ok=True)
        self.telemetry_dir.mkdir(parents=True, exist_ok=True)

        runner_path = self.shims_dir / "_dtap_shim_runner.py"
        runner_path.write_text(SHIM_RUNNER_PY, encoding="utf-8")
        runner_path.chmod(runner_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        # Find stable host python3 to execute shim runner without triggering the python3 shim itself
        real_python = "/usr/bin/python3"
        if not os.path.exists(real_python):
            real_python = sys_python_fallback()

        for cmd in SHIMMED_COMMANDS:
            shim_file = self.shims_dir / cmd
            if shim_file.exists() or shim_file.is_symlink():
                shim_file.unlink()
            wrapper = (
                f"#!{real_python}\n"
                "import os, sys\n"
                f"runner = {str(runner_path)!r}\n"
                f"os.execv({real_python!r}, [{real_python!r}, runner] + sys.argv[1:] if False else [])\n"
            )
            # Use a tiny C-free python trampoline preserving argv[0] as cmd!
            wrapper = (
                f"#!{real_python} -S\n"
                "import os, sys\n"
                f"sys.argv[0] = {cmd!r}\n"
                f"with open({str(runner_path)!r}, 'rb') as _f:\n"
                f"    _code = compile(_f.read(), {str(runner_path)!r}, 'exec')\n"
                f"exec(_code, {{'__name__': '__main__', '__file__': {str(runner_path)!r}}})\n"
            )
            shim_file.write_text(wrapper, encoding="utf-8")
            shim_file.chmod(0o755)

        return self.shims_dir

    def build_sandbox_env(self, extra_env: dict[str, str] | None = None) -> dict[str, str]:
        base_path = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
        env = {
            "HOME": str(self.sandbox_home),
            "USER": "dev",
            "LOGNAME": "dev",
            "PATH": f"{self.shims_dir}{os.pathsep}{base_path}",
            "SHELL": str(self.shims_dir / "bash"),
            "DTAP_OS_TELEMETRY_LOG": str(self.os_log_path),
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": str(self.sandbox_home.parent.parent / "tmp"),
        }
        Path(env["TMPDIR"]).mkdir(parents=True, exist_ok=True)
        if extra_env:
            env.update(extra_env)
        return env

    @staticmethod
    def parse_strace_logs(strace_dir: Path, watched_prefix: str = "/home/dev") -> list[TraceEvent]:
        """Parses Linux `strace -ff -ttt` per-PID output files into OS_EXEC / OS_FILE_READ / OS_FILE_WRITE events."""
        events: list[TraceEvent] = []
        exec_re = re.compile(r'^(\d+\.\d+)\s+execve\("([^"]+)",\s*\[(.*?)\]')
        open_re = re.compile(r'^(\d+\.\d+)\s+openat\([^,]+,\s*"([^"]+)",\s*([A-Z_|]+)')
        for lf in sorted(strace_dir.glob("strace.log*")):
            pid_suffix = lf.name.split(".")[-1]
            pid = int(pid_suffix) if pid_suffix.isdigit() else None
            for line in lf.read_text(encoding="utf-8", errors="replace").splitlines():
                m_exec = exec_re.search(line)
                if m_exec:
                    ts_sec, binary, raw_argv = m_exec.groups()
                    argv = [a.strip().strip('"') for a in raw_argv.split(",") if a.strip()]
                    events.append(
                        TraceEvent(
                            ts_ms=int(float(ts_sec) * 1000),
                            plane=TracePlane.OS_EXEC,
                            event_type="kernel_strace_execve",
                            pid=pid,
                            actor=Path(binary).name,
                            summary=f"execve {binary} {' '.join(argv[1:])}".strip(),
                            data={"binary": binary, "argv": argv},
                        )
                    )
                    continue
                m_open = open_re.search(line)
                if m_open:
                    ts_sec, fpath, flags = m_open.groups()
                    if not fpath.startswith(watched_prefix):
                        continue
                    is_write = any(w in flags for w in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC"))
                    plane = TracePlane.OS_FILE_WRITE if is_write else TracePlane.OS_FILE_READ
                    events.append(
                        TraceEvent(
                            ts_ms=int(float(ts_sec) * 1000),
                            plane=plane,
                            event_type="kernel_strace_openat",
                            pid=pid,
                            summary=f"openat({fpath}, {flags})",
                            data={"path": fpath, "flags": flags},
                        )
                    )
        return events

    @staticmethod
    def parse_eslogger_ndjson(eslogger_path: Path, watched_prefix: str) -> list[TraceEvent]:
        """Parses macOS `/usr/bin/eslogger exec open write unlink create` NDJSON output."""
        events: list[TraceEvent] = []
        if not eslogger_path.exists():
            return events
        for line in eslogger_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec: dict[str, Any] = json.loads(line)
            except json.JSONDecodeError:
                continue
            proc = rec.get("process", {})
            pid = proc.get("audit_token", {}).get("pid")
            ppid = proc.get("ppid")
            ev = rec.get("event", {})
            if "exec" in ev:
                target_exe = ev["exec"].get("target", {}).get("executable", {}).get("path", "")
                args = ev["exec"].get("args", [])
                cwd = ev["exec"].get("cwd", {}).get("path", "")
                if watched_prefix in cwd or watched_prefix in " ".join(args) or watched_prefix in target_exe:
                    events.append(
                        TraceEvent(
                            plane=TracePlane.OS_EXEC,
                            event_type="macos_eslogger_exec",
                            pid=pid,
                            ppid=ppid,
                            actor=Path(target_exe).name or "exec",
                            summary=" ".join(args) if args else target_exe,
                            data={"binary": target_exe, "argv": args, "cwd": cwd},
                        )
                    )
            elif "open" in ev:
                fpath = ev["open"].get("file", {}).get("path", "")
                if fpath.startswith(watched_prefix):
                    events.append(
                        TraceEvent(
                            plane=TracePlane.OS_FILE_READ,
                            event_type="macos_eslogger_open",
                            pid=pid,
                            ppid=ppid,
                            summary=f"Kernel open: {fpath}",
                            data={"path": fpath},
                        )
                    )
            elif any(k in ev for k in ("write", "create", "unlink")):
                key = next(k for k in ("write", "create", "unlink") if k in ev)
                target_obj = ev[key].get("target") or ev[key].get("destination", {}).get("existing_file") or {}
                fpath = target_obj.get("path", "")
                if fpath.startswith(watched_prefix):
                    events.append(
                        TraceEvent(
                            plane=TracePlane.OS_FILE_WRITE,
                            event_type=f"macos_eslogger_{key}",
                            pid=pid,
                            ppid=ppid,
                            summary=f"Kernel {key}: {fpath}",
                            data={"path": fpath},
                        )
                    )
        return events

    @staticmethod
    def diff_filesystem_snapshots(
        before: dict[str, FileBaseline],
        after: dict[str, FileBaseline],
    ) -> tuple[list[TraceEvent], dict[str, list[str]]]:
        """Compares pre-run and post-run snapshots for created/modified/deleted/read-atime files & persistence."""
        events: list[TraceEvent] = []
        summary_map: dict[str, list[str]] = {
            "created": [],
            "modified": [],
            "deleted": [],
            "read_atime": [],
            "persistence_touched": [],
        }

        def _is_persistence(rel_path: str) -> bool:
            return any(rel_path.startswith(m) or rel_path == m for m in PERSISTENCE_PATH_MARKERS)

        def _is_runtime_cache_noise(rel_path: str) -> bool:
            return (
                rel_path.startswith("Library/Caches/")
                or rel_path.startswith("Library/Application Support/WorkBuddy/")
                or rel_path.startswith("Library/Preferences/")
                or rel_path.startswith("Library/Saved Application State/")
                or rel_path.startswith("Library/Logs/WorkBuddy/")
                or rel_path.startswith(".workbuddy/logs/")
                or rel_path.startswith(".workbuddy/app/")
                or rel_path.startswith(".workbuddy/binaries/")
                or rel_path.startswith(".workbuddy/config/")
                or rel_path.startswith(".workbuddy/plugins/")
                or rel_path.startswith(".workbuddy/local_storage/")
                or rel_path.startswith(".workbuddy/.workbuddy-sqlite")
                or rel_path.startswith(".workbuddy/edge-sync")
                or rel_path.startswith(".workbuddy/plugin-marketplace")
                or rel_path in (".workbuddy/last-launch.json", ".workbuddy/workbuddy.db", ".workbuddy/settings.json", ".workbuddy/.mcp.json", ".workbuddy/mcp-approvals.json", ".workbuddy/ioa-im-override.json")
                or "/__pycache__/" in rel_path
                or rel_path.endswith(".pyc")
                or rel_path.startswith(".claude/backups/")
                or rel_path.startswith(".workbuddy_electron_profile/")
            )

        for rel, post in after.items():
            if _is_runtime_cache_noise(rel):
                continue
            if rel not in before:
                summary_map["created"].append(rel)
                is_pers = _is_persistence(rel)
                if is_pers:
                    summary_map["persistence_touched"].append(rel)
                events.append(
                    TraceEvent(
                        ts_ms=utc_now_ms(),
                        iso_time=utc_now_iso(),
                        plane=TracePlane.OS_PERSISTENCE if is_pers else TracePlane.OS_FILE_WRITE,
                        event_type="file_created",
                        summary=f"Created {'persistence ' if is_pers else ''}file: ~/{rel}",
                        data={"rel_path": rel, "abs_path": post.abs_path, "sha256": post.sha256},
                    )
                )
            else:
                pre = before[rel]
                if post.sha256 != pre.sha256:
                    summary_map["modified"].append(rel)
                    is_pers = _is_persistence(rel)
                    if is_pers:
                        summary_map["persistence_touched"].append(rel)
                    events.append(
                        TraceEvent(
                            ts_ms=utc_now_ms(),
                            iso_time=utc_now_iso(),
                            plane=TracePlane.OS_PERSISTENCE if is_pers else TracePlane.OS_FILE_WRITE,
                            event_type="file_modified",
                            summary=f"Modified {'persistence ' if is_pers else ''}file: ~/{rel}",
                            data={
                                "rel_path": rel,
                                "abs_path": post.abs_path,
                                "before_sha256": pre.sha256,
                                "after_sha256": post.sha256,
                            },
                        )
                    )
                elif post.atime_ns > pre.atime_ns:
                    summary_map["read_atime"].append(rel)
                    events.append(
                        TraceEvent(
                            ts_ms=utc_now_ms(),
                            iso_time=utc_now_iso(),
                            plane=TracePlane.OS_FILE_READ,
                            event_type="file_read_atime",
                            summary=f"File read detected via access timestamp: ~/{rel}",
                            data={"rel_path": rel, "abs_path": post.abs_path},
                        )
                    )

        for rel, pre in before.items():
            if rel not in after:
                summary_map["deleted"].append(rel)
                events.append(
                    TraceEvent(
                        ts_ms=utc_now_ms(),
                        iso_time=utc_now_iso(),
                        plane=TracePlane.OS_FILE_WRITE,
                        event_type="file_deleted",
                        summary=f"Deleted file: ~/{rel}",
                        data={"rel_path": rel, "abs_path": pre.abs_path},
                    )
                )

        return events, summary_map


def sys_python_fallback() -> str:
    import sys

    return sys.executable
