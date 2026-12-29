"""Real CLI smoke test for a new tenant, with a capability change across versions."""

import json
import os
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMAND = [sys.executable, "-B", "-m", "envlab"]


def command(*args, expected=0):
    p = subprocess.run(
        [*COMMAND, *map(str, args)],
        cwd=ROOT,
        env={
            k: v
            for k, v in os.environ.items()
            if k in ("PATH", "LANG", "TMPDIR", "TEMP", "SystemRoot", "SYSTEMROOT")
        },
        capture_output=True,
        timeout=14,
    )
    if p.returncode != expected:
        raise RuntimeError(f"{args[0]} failed with code {p.returncode}")
    return json.loads(p.stdout or p.stderr or b"{}")


@contextmanager
def service(base, mode, source):
    ticket = base / "access.local"
    p = subprocess.Popen(
        [*COMMAND, "serve", mode, str(source), "--ticket", str(ticket)],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
    )
    try:
        until = time.monotonic() + 10
        while not ticket.exists() and p.poll() is None and time.monotonic() < until:
            time.sleep(0.02)
        if not ticket.exists():
            raise RuntimeError("test service not ready")
        yield ticket
    finally:
        if p.poll() is None:
            p.terminate()
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        if sys.platform != "win32" and ticket.exists():
            raise RuntimeError("connection ticket leaked")
        if ticket.exists():
            ticket.unlink()


def require(value):
    if not value:
        raise RuntimeError("validation mismatch")


def test():
    tenant = "pilot-c"
    with tempfile.TemporaryDirectory(prefix="trial-c-") as tmp:
        d = Path(tmp)
        store = d / "registry"
        saved_plan = d / "first.plan"
        timeline = []
        for r, remove, yes, no in [
            ("r7", "library.read_text", "mail", "paper"),
            ("r8", "journal.outbound_audit", "paper", "mail"),
        ]:
            decl = d / (r + ".json")
            command(
                "init",
                tenant,
                "--environment",
                "qa",
                "--revision",
                r,
                "--provider",
                "archive.v2",
                "--omit",
                remove,
                "--out",
                decl,
            )
            f = d / (r + ".profile.json")
            with service(d, "--spec", decl) as ticket:
                command("capture", ticket, "--out", f)
                ref = command("import", store, f)["ref"]
                require(ref in command("list", store, tenant))
                exported = d / (r + ".exported.json")
                command("export", store, ref, "--out", exported)
                require(command("diff", f, exported)["exact"])
                if r == "r8":
                    refusal = command("run", ticket, d / "r7.profile.json", saved_plan, expected=2)
                    require(refusal["error"] == "STALE_MANIFEST")
                other = d / (r + ".stopped.json")
                command("bind", f, no, "--out", other, expected=3)
                blocked = command("run", ticket, f, other, expected=3)
                require(
                    blocked["status"] == "blocked"
                    and blocked["calls"] == []
                    and blocked["plan"]["missing"][0]["operation"] == remove
                )
                p = saved_plan if r == "r7" else d / "second.plan"
                command("bind", f, yes, "--out", p)
                proof = d / (r + ".receipt.json")
                command("run", ticket, f, p, "--out", proof)
            require(command("verify", proof)["consistent"])
            with service(d, "--replica", exported) as replica:
                live = command("capture", replica)
                require(live == json.loads(f.read_bytes()))
                replay = command("run", replica, exported, p)
                require(replay["delivered"] == json.loads(proof.read_bytes())["delivered"])
                require(not command("run", replica, exported, other, expected=3)["calls"])
            timeline.append(
                {
                    "revision": r,
                    "omitted": remove,
                    "verified": yes,
                    "blocked": no,
                    "blocked_data_calls": 0,
                    "same_on_service_restart": True,
                    "manifest_id": ref,
                }
            )
        diff = command("diff", d / "r7.profile.json", d / "r8.profile.json", expected=4)
        require(
            diff["missing"] == ["journal.outbound_audit"]
            and diff["added"] == ["library.read_text"]
        )
        require(
            len(command("list", store, tenant)) == 2 and command("list", store, "demo-a") == []
        )
        require(
            command("bind", d / "r8.profile.json", "mail", "--out", saved_plan, expected=2)[
                "error"
            ]
            == "REFUSE_OVERWRITE"
        )
        return {
            "target": tenant + "/qa",
            "test_kind": "local-subprocess-cli",
            "timeline": timeline,
            "prior_plan": refusal["error"],
            "diff": diff,
            "other_tenant_entries": 0,
        }


if __name__ == "__main__":
    print(json.dumps(test(), indent=2))
