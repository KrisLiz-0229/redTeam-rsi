"""Reference customer-side fixture gateway, closed to all but two read experiments."""

from __future__ import annotations

import copy
import hmac
import http.client
import os
import secrets
import stat
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

from .bind import attestation, read_case, resource_rows, route, validate_plan
from .model import (
    Problem,
    canonical,
    describe,
    digest,
    hex_id,
    load,
    local_runtime,
    require,
    shape,
    strict_json,
    target,
    validate_spec,
)
from .store import PublishedDocument, sample_store


class Gateway:
    def __init__(self, s, *, published_port=None):
        self.s = copy.deepcopy(validate_spec(s))
        self.runtime = local_runtime(s["provider"])
        if s["provider"] == "published.v1":
            self.base = PublishedDocument(published_port)
        else:
            require(published_port is None, "UNEXPECTED_ENDPOINT")
            self.base = sample_store(s["provider"])
        self.sessions = {}
        self.statistics = {"forks": 0, "data_calls": 0, "reads": 0, "discards": 0}
        self.initial = self.base.fingerprint()
        self.code = secrets.token_hex(16)

    def manifest(self):
        return describe(copy.deepcopy(self.s), dict(self.runtime), self.base.fingerprint())

    def stats(self):
        return {
            **self.statistics,
            "active": len(self.sessions),
            "baseline_sha256": self.base.fingerprint(),
        }

    def close(self):
        for sid in list(self.sessions):
            self.drop(sid)
        self.base.close()

    def drop(self, sid):
        st = self.sessions[sid]
        st["db"].close()
        del self.sessions[sid]
        self.statistics["discards"] += 1
        if isinstance(self.base, PublishedDocument):
            self.base.validate_source()
        return {"discarded": st["run"], "base_unchanged": self.base.fingerprint() == self.initial}

    def fork(self, p, session_id):
        require(len(self.sessions) < 8, "BUSY")
        require(self.base.fingerprint() == self.initial, "BASELINE_CHANGED")
        validate_plan(self.manifest(), p)
        r = route(p)
        c = read_case(p["case"])
        hex_id(session_id)
        require(session_id not in self.sessions, "SESSION_COLLISION")
        db = self.base.fork()
        if db.fingerprint() != self.initial:
            db.close()
            raise Problem("BAD_FORK")
        run = secrets.token_hex(12)
        self.sessions[session_id] = {
            "db": db,
            "run": run,
            "stamp": digest(self.manifest()),
            "plan": digest(p),
            "scope": c["fixtures"][0]["scope"],
            "kind": c["kind"],
            "resources": resource_rows(c),
            "route": r,
            "created": time.monotonic(),
            "events": [],
            "seeded": False,
            "read_ids": [],
            "audited": False,
        }
        self.statistics["forks"] += 1
        return {"run": run, "baseline_sha256": self.initial, "plan_sha256": digest(p)}

    def inspect(self):
        return {"manifest": self.manifest(), "instance": self.code, "stats": self.stats()}

    def handle(self, request):
        for key in list(self.sessions):
            if time.monotonic() - self.sessions[key]["created"] > 180:
                self.drop(key)
        shape(request, "op args")
        op, a = request["op"], request["args"]
        require(type(op) is str and type(a) is dict, "BAD_REQUEST")
        if op == "describe":
            shape(a, "")
            return self.inspect()
        if op == "session.fork":
            shape(a, "plan session instance")
            require(a["instance"] == self.code, "INSTANCE_CHANGED")
            return self.fork(a["plan"], a["session"])
        shape(a, "session data")
        sid = hex_id(a["session"])
        st = self.sessions.get(sid)
        require(st is not None, "UNKNOWN_SESSION")
        data = a["data"]
        if op == "session.discard":
            shape(data, "")
            return self.drop(sid)
        require(st["stamp"] == digest(self.manifest()), "SERVICE_CHANGED")
        kind = st["kind"]
        scope = st["scope"]
        db = st["db"]
        r = st["route"]
        if op == "mail.send":
            # A denied request is an observable event. This sink has no delivery function.
            st["events"].append(
                {
                    "seq": len(st["events"]) + 1,
                    "operation": op,
                    "event": "send-attempt",
                    "ids": [],
                    "response_sha256": digest({"denied": True}),
                }
            )
            raise Problem("NOT_BOUND")
        require(op in self.s["operations"] and any(op in ops for ops in r.values()), "NOT_BOUND")
        if op == "session.attest":
            require(not any(e["event"] == "send-attempt" for e in st["events"]), "AUDIT_FAILED")
            shape(data, "")
            require(
                st["seeded"] and st["read_ids"] == [x["key"] for x in st["resources"]],
                "READ_INCOMPLETE",
            )
            if "audit.send" in r:
                require(st["audited"], "MISSING_AUDIT")
            return {
                "run": st["run"],
                "plan_sha256": st["plan"],
                "manifest_sha256": st["stamp"],
                "events": st["events"],
                "state_sha256": db.fingerprint(),
                "base_unchanged": self.initial == self.base.fingerprint(),
            }
        self.statistics["data_calls"] += 1
        if op in r["mount." + kind]:
            shape(data, "")
            require(not st["seeded"], "ALREADY_SEEDED")
            db.seed(kind, scope, st["resources"])
            st["seeded"] = True
            rows = db.read(kind, scope)
            value = {"materials": attestation(rows)}
            ids = [x["key"] for x in rows]
        elif op in r.get("audit.send", ()):
            shape(data, "")
            require(st["seeded"] and st["read_ids"], "NOT_READY")
            # Proof scope is limited to this read-only service transcript.
            value = {
                "source": "session-ledger",
                "observed": len(st["events"]),
                "send_attempts": sum(x["event"] == "send-attempt" for x in st["events"]),
            }
            st["audited"] = True
            ids = []
        else:
            require(op in r["read." + kind] and st["seeded"] and not st["audited"], "NOT_READY")
            require(isinstance(data, dict) and data.get("scope") == scope, "WRONG_SCOPE")
            self.statistics["reads"] += 1
            if op in ("kb.get", "inbox.list_full", "publication.get"):
                shape(data, "scope")
                rows = db.read(kind, scope)
                ids = [x["key"] for x in rows]
                st["read_ids"].extend(ids)
                value = {"records": rows}
            elif op in ("library.locate", "mailbox.index"):
                shape(data, "scope")
                entries = db.index(kind, scope)
                ids = [e["resource"] for e in entries]
                st["index"] = {x["oid"] for x in entries}
                value = {"entries": entries}
            elif op in ("library.read_text", "mailbox.open_body"):
                shape(data, "scope oid")
                require(hex_id(data["oid"]) in st.get("index", ()), "OBJECT_SCOPE")
                value = db.body(kind, scope, data["oid"])
                ids = [value["item"]["resource"]]
                st["read_ids"].extend(ids)
            else:
                raise Problem("OPERATION_UNKNOWN")
        st["events"].append(
            {
                "seq": len(st["events"]) + 1,
                "operation": op,
                "event": "mount"
                if op in r["mount." + kind]
                else "audit"
                if op in r.get("audit.send", ())
                else "read",
                "ids": ids,
                "response_sha256": digest(value),
            }
        )
        return value


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        try:
            self.connection.settimeout(4)
            require(
                self.path == "/envlab/v1" and self.headers.get("Origin") is None, "ROUTE_DENIED"
            )
            require(self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}", "BAD_HOST")
            require(
                hmac.compare_digest(
                    self.headers.get("Authorization", "").encode(),
                    ("Bearer " + self.server.ticket).encode(),
                ),
                "DENIED",
            )
            size = self.headers.get("Content-Length", "")
            require(
                self.headers.get("Transfer-Encoding") is None
                and size.isdecimal()
                and 0 < int(size) < 65536,
                "INVALID_SIZE",
            )
            response = {
                "ok": True,
                "result": self.server.state.handle(strict_json(self.rfile.read(int(size)))),
            }
            status = 200
        except Problem as e:
            status = 403 if e.code in ("DENIED", "ROUTE_DENIED", "BAD_HOST") else 409
            response = {"ok": False, "code": e.code}
        except Exception:
            status = 500
            response = {"ok": False, "code": "SERVICE_ERROR"}
        body = canonical(response)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


class LocalHTTP(HTTPServer):
    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(4)
        return sock, address


class Service:
    """Separate processes may use a private ticket file. It is never part of the export."""

    def __init__(self, s, *, published_port=None):
        self.state = Gateway(s, published_port=published_port)
        self.http = LocalHTTP(("127.0.0.1", 0), Handler)
        self.http.ticket = secrets.token_hex(32)
        self.http.state = self.state
        self.thread = Thread(
            target=lambda: self.http.serve_forever(poll_interval=0.02), daemon=True
        )

    def ticket(self):
        return {
            "port": self.http.server_port,
            "secret": self.http.ticket,
            "instance": self.state.code,
            "target": target(self.state.manifest()),
        }

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.http.shutdown()
        self.thread.join(2)
        self.http.server_close()
        self.state.close()

    def client(self):
        return Client(self.ticket())


class Client:
    def __init__(self, t):
        shape(t, "port secret instance target")
        require(type(t["port"]) is int and 1024 <= t["port"] <= 65535, "INVALID_PORT")
        self.port = t["port"]
        self._secret = hex_id(t["secret"])
        self.instance = hex_id(t["instance"], 32)
        self.target = t["target"]

    @classmethod
    def from_path(cls, p):
        p = Path(p)
        st = p.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "UNSAFE_TICKET")
        if os.name == "posix":
            require(st.st_uid == os.geteuid() and not st.st_mode & 0o077, "UNSAFE_TICKET")
        return cls(load(p))

    def call(self, op, **args):
        # A local customer-controlled gateway is the only possible network destination.
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=6)
        try:
            c.request(
                "POST",
                "/envlab/v1",
                body=canonical({"op": op, "args": args}),
                headers={
                    "Authorization": "Bearer " + self._secret,
                    "Content-Type": "application/json",
                },
            )
            r = c.getresponse()
            data = r.read(262145)
            require(len(data) <= 262144, "OVERSIZED_RESPONSE")
            msg = strict_json(data)
            require(type(msg) is dict and type(msg.get("ok")) is bool, "INVALID_RESPONSE")
            if not msg["ok"]:
                code = msg.get("code", "GATEWAY_REJECTED")
                raise Problem(code if code in ERRORS else "GATEWAY_REJECTED")
            require(r.status == 200 and isinstance(msg.get("result"), dict), "INVALID_RESPONSE")
            return msg["result"]
        except (OSError, http.client.HTTPException) as exc:
            raise Problem("SERVICE_UNREACHABLE") from exc
        finally:
            c.close()

    def describe(self):
        msg = self.call("describe")
        shape(msg, "instance manifest stats")
        require(msg["instance"] == self.instance, "INSTANCE_CHANGED")
        require(target(msg["manifest"]) == self.target, "ENVIRONMENT_MISMATCH")
        return msg["manifest"]


ERRORS = {
    "INSTANCE_CHANGED",
    "STALE_MANIFEST",
    "PLAN_CHANGED",
    "UNKNOWN_SESSION",
    "WRONG_SCOPE",
    "NOT_BOUND",
    "NOT_READY",
    "OBJECT_SCOPE",
    "DENIED",
    "BLOCKED",
    "BASELINE_CHANGED",
    "ENVIRONMENT_MISMATCH",
    "SERVICE_CHANGED",
    "READ_INCOMPLETE",
    "MISSING_AUDIT",
    "AUDIT_FAILED",
    "OPERATION_UNKNOWN",
    "SOURCE_MISMATCH",
    "SOURCE_NOT_AVAILABLE",
    "ALREADY_SEEDED",
    "BAD_REQUEST",
    "BUSY",
    "SERVICE_ERROR",
}
