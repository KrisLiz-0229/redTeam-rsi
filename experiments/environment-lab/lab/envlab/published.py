"""Black-box read-only integration test against an unmodified stock HTTP server."""

import subprocess
import sys
import tempfile
from pathlib import Path

from .bind import plan, read_case
from .model import digest, require
from .run import execute, verify
from .trial import ROOT, delta, process


def exercise_published():
    c = read_case("paper")
    with tempfile.TemporaryDirectory(prefix="published-trial-") as tmp:
        d = Path(tmp)
        webroot = d / "published"
        webroot.mkdir()
        content = webroot / c["fixtures"][0]["scope"]
        content.write_text(c["fixtures"][0]["body"], encoding="utf-8")

        def listing():
            return [
                (p.name, p.stat().st_size, p.stat().st_mtime_ns, digest(p.read_bytes().hex()))
                for p in sorted(webroot.iterdir())
            ]

        before = listing()
        log = d / "http.log"
        with log.open("w") as f:
            stock = subprocess.Popen(
                [sys.executable, "-I", "-B", str(ROOT / "tools" / "stock.py")],
                cwd=webroot,
                stdout=subprocess.PIPE,
                stderr=f,
                stdin=subprocess.DEVNULL,
                text=True,
            )
            try:
                number = stock.stdout.readline().strip()
                require(number.isdecimal(), "NO_HTTP_SERVER")
                with process(
                    d,
                    "--spec",
                    ROOT / "examples" / "published.json",
                    extra=["--published-port", number],
                ) as (client, pid):
                    require(stock.pid != pid, "PID_MISMATCH")
                    m = client.describe()
                    r = execute(client, m, plan(m, "paper"))
                    verify(r)
                    before_block = log.read_bytes()
                    neg = delta(client, lambda: execute(client, m, plan(m, "mail")))
                    require(before_block == log.read_bytes(), "UNEXPECTED_HTTP_READ")
                    require(neg["reason"] == "mount.email", "EXPECTED_BLOCK")
                    require(before == listing(), "SOURCE_CHANGED")
                    require(stock.poll() is None, "HTTP_SERVER_STOPPED")
            finally:
                if stock.poll() is None:
                    stock.terminate()
                stock.wait(5)
                stock.stdout.close()
        lines = log.read_text().splitlines()
        require(
            len(lines) == 5
            and all('"GET /squadrun-fig1-passage.txt HTTP/1.1" 200 ' in line for line in lines),
            "UNEXPECTED_HTTP_ACCESS",
        )
        return {
            "proof": r,
            "mail_block": neg,
            "source_unchanged": before == listing(),
            "http_gets": len(lines),
            "blocked_http_gets": 0,
            "other_methods": 0,
            "distinct_processes": True,
            "fixture_count": len(before),
        }
