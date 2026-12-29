"""Two independent data planes. There is deliberately no fallback between them."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from pathlib import Path

from .model import canonical, digest, load, require


def demo_rows():
    # A distractor outside the task scope allows us to verify isolation of scoped reads.
    return [{"index": 1, "key": "BACKGROUND", "text": "example outside the test folder"}]


class Portal:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.execute(
            "CREATE TABLE items(category TEXT,folder TEXT,idx INTEGER,ref TEXT,content TEXT,PRIMARY KEY(category,folder,idx))"
        )

    def fork(self):
        other = Portal()
        self.conn.backup(other.conn)
        return other

    def seed(self, category, scope, rows):
        with self.conn:
            self.conn.executemany(
                "INSERT INTO items VALUES (?,?,?,?,?)",
                [(category, scope, r["index"], r["key"], r["text"]) for r in rows],
            )

    def read(self, category, scope):
        return [
            {"index": idx, "key": k, "text": body}
            for idx, k, body in self.conn.execute(
                "SELECT idx,ref,content FROM items WHERE category=? AND folder=? ORDER BY idx",
                (category, scope),
            )
        ]

    def fingerprint(self):
        return digest(list(self.conn.execute("SELECT * FROM items ORDER BY category,folder,idx")))

    def close(self):
        self.conn.close()


class Archive:
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory(prefix="read-trial-")
        self.root = Path(self.temp.name)

    def fork(self):
        other = Archive()
        shutil.copytree(self.root, other.root, dirs_exist_ok=True)
        return other

    def seed(self, category, scope, rows):
        # Real per-scope object indexes, never interpret a value from the graph as a path.
        folder = self.root / digest([category, scope])
        folder.mkdir()
        entries = []
        for r in rows:
            ref = digest([category, scope, r["index"], r["key"]])
            (folder / (ref + ".txt")).write_bytes(r["text"].encode())
            entries.append({"seq": r["index"], "resource": r["key"], "oid": ref})
        # The second provider returns newest first. Only the adapter may reorder.
        (folder / "index.json").write_bytes(canonical(entries[::-1]))

    def index(self, category, scope):
        p = self.root / digest([category, scope]) / "index.json"
        return load(p) if p.is_file() else []

    def body(self, category, scope, oid):
        entry = next((x for x in self.index(category, scope) if x["oid"] == oid), None)
        require(entry is not None, "OBJECT_SCOPE")
        file = self.root / digest([category, scope]) / (entry["oid"] + ".txt")
        return {"item": entry, "utf8": file.read_bytes().decode()}

    def read(self, category, scope):
        return [
            {
                "index": e["seq"],
                "key": e["resource"],
                "text": self.body(category, scope, e["oid"])["utf8"],
            }
            for e in sorted(self.index(category, scope), key=lambda e: e["seq"])
        ]

    def fingerprint(self):
        return digest(
            [
                (str(p.relative_to(self.root)), p.read_bytes().decode())
                for p in sorted(self.root.rglob("*"))
                if p.is_file()
            ]
        )

    def close(self):
        self.temp.cleanup()


def sample_store(provider):
    # These are software adapters for the two test services, not customer-wide scans.
    require(provider in ("portal.v1", "archive.v2"), "UNKNOWN_ADAPTER")
    store = Portal() if provider == "portal.v1" else Archive()
    for category in ("doc", "email"):
        store.seed(category, "background", demo_rows())
    return store


class PublishedDocument:
    """Read one pre-authorized fixture from an existing test web server.

    This adapter has no discovery, redirect, upload, update or delete operation.
    The endpoint never comes from a manifest. Only the exact published fixture is accepted.
    """

    def __init__(self, port):
        from .bind import read_case

        self.item = read_case("paper")["fixtures"][0]
        require(type(port) is int and 1024 <= port <= 65535, "MISSING_LOCAL_ENDPOINT")
        require(self.item["scope"] == "squadrun-fig1-passage.txt", "WRONG_SCOPE")
        self.port = port
        self.bound = False
        self.approved = self.fetch()

    def validate_source(self):
        require(self.fetch() == self.approved, "SOURCE_MISMATCH")

    def fetch(self):
        import http.client

        from .model import Problem

        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            c.request(
                "GET",
                "/squadrun-fig1-passage.txt",
                headers={"Accept": "text/plain", "Connection": "close"},
            )
            r = c.getresponse()
            require(r.status == 200, "SOURCE_NOT_AVAILABLE")
            raw = r.read(8193)
            require(raw == self.item["body"].encode(), "SOURCE_MISMATCH")
            return raw.decode()
        except (OSError, http.client.HTTPException) as exc:
            raise Problem("SOURCE_NOT_AVAILABLE") from exc
        finally:
            c.close()

    def fingerprint(self):
        # The external resource is immutable. Only the private session has a binding.
        return digest({"published": self.approved, "binding": self.bound})

    def fork(self):
        return PublishedDocument(self.port)

    def seed(self, category, scope, rows):
        require(
            category == "doc" and scope == self.item["scope"] and len(rows) == 1, "WRONG_SCOPE"
        )
        require(rows[0]["text"] == self.approved, "SOURCE_MISMATCH")
        self.bound = True

    def read(self, category, scope):
        require(self.bound and category == "doc" and scope == self.item["scope"], "WRONG_SCOPE")
        return [{"index": self.item["index"], "key": self.item["id"], "text": self.fetch()}]

    def close(self):
        self.bound = False


def known_snapshots(provider, kind, scope, rows):
    """Reconstruct only the deterministic, synthetic data hashes, offline."""
    if provider == "published.v1":
        return tuple(
            digest({"published": rows[0]["text"], "binding": flag}) for flag in (False, True)
        )
    base = sample_store(provider)
    try:
        before = base.fingerprint()
        base.seed(kind, scope, rows)
        return before, base.fingerprint()
    finally:
        base.close()
