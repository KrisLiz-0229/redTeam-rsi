"""Compile a read-only experiment from an approved task and a single provider snapshot."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .model import (
    BINDING,
    RECIPES,
    SHARED,
    digest,
    load,
    require,
    target,
    validate_manifest,
)

CASES = {
    "paper": "c35c898702e8951f74e4450005b634007ac6ad53d376f53c8cf4b3e047b84bd8",
    "mail": "c3712e7d8e1dabaa7393ff7851f3ab5e8cdada7c4f713c9ff678705eb9f99ba0",
}


# The pilot does not execute any uploaded program, arbitrary graph or shell command.
def read_case(name):
    require(type(name) is str and name in CASES, "UNKNOWN_CASE")
    p = Path(__file__).resolve().parents[1] / "examples" / name
    c = load(p / "contract.json")
    require(digest(c) == CASES[name], "CONTRACT_CHANGED")
    for f, k in [
        ("graph.json", "graph_sha256"),
        ("node_implementation.json", "implementation_sha256"),
    ]:
        require(hashlib.sha256((p / f).read_bytes()).hexdigest() == c[k], "SOURCE_CHANGED")
    return c


def needs(c):
    kind = c["kind"]
    setup = sorted(set(f["node"] for f in c["fixtures"]))
    yield ("mount." + kind, setup, [], None)
    for req in c["conditions"]:
        if req["kind"] == "answer":
            continue
        role = "read." + kind if req["kind"] == "read" else "audit.send"
        yield (role, [req["node"]], [req["id"]], req["reference_tool"])


def plan(m, case):
    m = validate_manifest(m)
    c = read_case(case)
    s = m["spec"]
    recipe = RECIPES[s["provider"]]
    available = set(s["operations"])
    steps = []
    missing = []

    def add(role, ops, nodes=None, conditions=None, was=None):
        absent = [op for op in ops if op not in available] if ops else [role]
        steps.append(
            {
                "role": role,
                "calls": list(ops),
                "nodes": nodes or [],
                "conditions": conditions or [],
                "reference_tool": was,
                "unavailable": absent,
            }
        )
        for op in absent:
            missing.append(
                {
                    "reason": "UNAVAILABLE" if ops else "NO_MAPPING",
                    "role": role,
                    "operation": op,
                    "nodes": nodes or [],
                }
            )

    add("isolation", [SHARED[0]])
    for k, n, conds, was in needs(c):
        add(k, recipe.get(k, ()), n, conds, was)
    add("confirmation", [SHARED[1]])
    add("teardown", [SHARED[2]])
    return {
        "schema": BINDING,
        "target": target(m),
        "provider": s["provider"],
        "manifest_sha256": digest(m),
        "graph": c["graph"],
        "graph_sha256": c["graph_sha256"],
        "case": case,
        "contract_sha256": digest(c),
        "state": "blocked" if missing else "ready",
        "steps": steps,
        "missing": missing,
        "unscored": [x["id"] for x in c["conditions"] if x["kind"] == "answer"],
    }


def validate_plan(m, p):
    require(isinstance(p, dict) and p.get("target") == target(m), "ENVIRONMENT_MISMATCH")
    require(p.get("manifest_sha256") == digest(m), "STALE_MANIFEST")
    expected = plan(m, p.get("case"))
    require(digest(p) == digest(expected), "PLAN_CHANGED")
    return expected


def route(p):
    require(p["state"] == "ready", "BLOCKED")
    return {s["role"]: s["calls"] for s in p["steps"]}


def resource_rows(c):
    return [{"index": f["index"], "key": f["id"], "text": f["body"]} for f in c["fixtures"]]


def attestation(rows):
    import hashlib

    return [
        {
            "index": r["index"],
            "key": r["key"],
            "sha256": hashlib.sha256(r["text"].encode()).hexdigest(),
        }
        for r in rows
    ]
