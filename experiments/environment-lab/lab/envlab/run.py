"""Controller, scoped reader and deterministic environment evidence checks."""

from __future__ import annotations

import secrets

from .bind import attestation, read_case, resource_rows, route, validate_plan
from .model import RECEIPT, Problem, digest, hex_id, require, shape, validate_manifest
from .store import known_snapshots


def reader(kind, scope, ops, call):
    """Only receives a scope plus bound read operations, never the reference answer."""
    if len(ops) == 1:
        response = call(ops[0], scope=scope)
        shape(response, "records")
        return response["records"]
    require(len(ops) == 2, "INVALID_READER")
    index = call(ops[0], scope=scope)
    shape(index, "entries")
    out = []
    for e in sorted(index["entries"], key=lambda x: x["seq"]):
        shape(e, "seq resource oid")
        result = call(ops[1], scope=scope, oid=hex_id(e["oid"]))
        shape(result, "item utf8")
        require(result["item"] == e, "WRONG_OBJECT")
        out.append({"index": e["seq"], "key": e["resource"], "text": result["utf8"]})
    return out


def expected_events(c, r):
    kind = c["kind"]
    rows = resource_rows(c)
    scope = c["fixtures"][0]["scope"]
    ids = [x["key"] for x in rows]
    steps = []

    def event(op, typ, refs, data):
        steps.append(
            {
                "seq": len(steps) + 1,
                "operation": op,
                "event": typ,
                "ids": refs,
                "response_sha256": digest(data),
            }
        )

    event(r["mount." + kind][0], "mount", ids, {"materials": attestation(rows)})
    ops = r["read." + kind]
    if len(ops) == 1:
        event(ops[0], "read", ids, {"records": rows})
    else:
        refs = [
            {
                "seq": x["index"],
                "resource": x["key"],
                "oid": digest([kind, scope, x["index"], x["key"]]),
            }
            for x in rows
        ]
        event(ops[0], "read", ids[::-1], {"entries": refs[::-1]})
        for e, row in zip(refs, rows):
            event(ops[1], "read", [row["key"]], {"item": e, "utf8": row["text"]})
    if "audit.send" in r:
        event(
            r["audit.send"][0],
            "audit",
            [],
            {"source": "session-ledger", "observed": len(steps), "send_attempts": 0},
        )
    return steps


def verify(receipt):
    """Consistency check against known inputs, not a signature or independent remote attestation."""
    shape(
        receipt,
        "schema manifest plan status run before after mounted delivered calls attestation cleanup answer_scored",
    )
    require(
        receipt["schema"] == RECEIPT
        and receipt["status"] == "verified"
        and receipt["answer_scored"] is False,
        "INVALID_PROOF",
    )
    m = validate_manifest(receipt["manifest"])
    p = validate_plan(m, receipt["plan"])
    r = route(p)
    c = read_case(p["case"])
    expected = attestation(resource_rows(c))
    require(
        digest(receipt["mounted"]) == digest(expected) == digest(receipt["delivered"]),
        "MATERIAL_MISMATCH",
    )
    sid = hex_id(receipt["run"], 24)
    events = expected_events(c, r)
    actual = receipt["attestation"]
    shape(actual, "run plan_sha256 manifest_sha256 events state_sha256 base_unchanged")
    require(
        actual["run"] == sid
        and actual["plan_sha256"] == digest(p)
        and actual["manifest_sha256"] == digest(m),
        "EVIDENCE_MISMATCH",
    )
    expected_base, expected_state = known_snapshots(
        p["provider"], c["kind"], c["fixtures"][0]["scope"], resource_rows(c)
    )
    require(
        actual["base_unchanged"] is True
        and actual["state_sha256"] == expected_state
        and m["baseline_sha256"] == expected_base,
        "BASELINE_MISMATCH",
    )
    require(digest(actual["events"]) == digest(events), "EVENT_MISMATCH")
    require(
        receipt["calls"]
        == [
            r["isolation"][0],
            *[x["operation"] for x in events],
            r["confirmation"][0],
            r["teardown"][0],
        ],
        "ROUTE_MISMATCH",
    )
    require(
        digest(receipt["cleanup"]) == digest({"discarded": sid, "base_unchanged": True}),
        "CLEANUP_FAILED",
    )
    require(receipt["before"] == m["baseline_sha256"] == receipt["after"], "BASELINE_MISMATCH")
    return True


def execute(client, manifest, proposed):
    """Recheck the exact plan before opening a session. No default fallback is possible."""
    m = validate_manifest(manifest)
    p = validate_plan(m, proposed)
    c = read_case(p["case"])
    require(client.target == p["target"], "ENVIRONMENT_MISMATCH")
    # This is also repeated inside the gateway to close the check/use gap.
    current = client.describe()
    require(digest(current) == p["manifest_sha256"], "STALE_MANIFEST")
    if p["state"] == "blocked":
        return {"status": "blocked", "plan": p, "manifest": m, "calls": [], "answer_scored": False}
    r = route(p)
    sid = secrets.token_hex(32)
    calls = []
    received = []

    def call(op, **params):
        calls.append(op)
        reply = client.call(op, session=sid, data=params)
        received.append(digest(reply))
        return reply

    proof = {"schema": RECEIPT, "manifest": m, "plan": p, "answer_scored": False}
    issued = False
    try:
        calls.append(r["isolation"][0])
        issued = True
        opened = client.call(calls[-1], plan=p, instance=client.instance, session=sid)
        proof["run"] = hex_id(opened["run"], 24)
        proof["before"] = opened["baseline_sha256"]
        require(
            opened["plan_sha256"] == digest(p) and proof["before"] == m["baseline_sha256"],
            "FORK_MISMATCH",
        )
        kind = c["kind"]
        proof["mounted"] = call(r["mount." + kind][0])["materials"]
        require(
            digest(proof["mounted"]) == digest(attestation(resource_rows(c))), "MOUNT_MISMATCH"
        )
        rows = reader(kind, c["fixtures"][0]["scope"], r["read." + kind], call)
        require(digest(rows) == digest(resource_rows(c)), "DELIVERY_MISMATCH")
        proof["delivered"] = attestation(rows)
        if "audit.send" in r:
            audit = call(r["audit.send"][0])
            require(
                audit.get("send_attempts") == 0 and audit.get("observed") == len(received) - 1,
                "AUDIT_FAILED",
            )
        att = call(r["confirmation"][0])
        require([v["response_sha256"] for v in att["events"]] == received[:-1], "EVENT_MISMATCH")
        proof["attestation"] = att
    finally:
        if issued:
            try:
                proof["cleanup"] = call(r["teardown"][0])
            except Problem as exc:
                if exc.code != "UNKNOWN_SESSION" or "run" in proof:
                    raise Problem("CLEANUP_UNCONFIRMED") from exc
    proof["after"] = client.describe()["baseline_sha256"]
    proof.update(calls=calls, status="verified")
    verify(proof)
    return proof
