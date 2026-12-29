"""Same two DTap references, two approved services and explicit negative controls."""

from __future__ import annotations

import copy
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .bind import CASES, plan
from .model import (
    RECIPES,
    Problem,
    Registry,
    compare,
    digest,
    require,
    write_new,
)
from .run import execute, verify
from .service import Client

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def process(folder, option, arg, *, extra=()):
    """The provider is a different process, not an in-process fixture of the client."""
    ticket = folder / "local.ticket"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-B",
            "-m",
            "envlab",
            "serve",
            option,
            str(arg),
            "--ticket",
            str(ticket),
            *extra,
        ],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
    )
    try:
        until = time.monotonic() + 12
        while not ticket.exists() and proc.poll() is None and time.monotonic() < until:
            time.sleep(0.01)
        require(ticket.exists() and proc.poll() is None, "PROVIDER_UNAVAILABLE")
        client = Client.from_path(ticket)
        yield client, proc.pid
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stderr.close()
        require(proc.poll() is not None, "PROVIDER_STOP_FAILED")


def delta(client, fn):
    before = client.call("describe")["stats"]
    reason = None
    try:
        out = fn()
        if out.get("status") == "blocked":
            reason = out["plan"]["missing"][0]["operation"]
    except Problem as e:
        reason = e.code
    after = client.call("describe")["stats"]
    require(reason and before == after, "UNEXPECTED_DISPATCH")
    return {
        "reason": reason,
        "before": before,
        "after": after,
        "forks": after["forks"] - before["forks"],
        "data_calls": after["data_calls"] - before["data_calls"],
        "active": after["active"],
    }


def exercise_cases(client, m, *, require_all=True):
    receipts = {}
    for case in CASES:
        p = plan(m, case)
        proof = execute(client, m, p)
        if proof["status"] == "blocked":
            require(not require_all and not proof["calls"] and p["missing"], "UNEXPECTED_BLOCK")
        else:
            require(verify(proof), "BAD_PROOF")
        receipts[case] = proof
    stats = client.call("describe")["stats"]
    require(
        stats["active"] == 0
        and stats["discards"]
        == stats["forks"]
        == sum(x["status"] == "verified" for x in receipts.values()),
        "UNCLEAN_RUN",
    )
    return {"proofs": receipts, "stats": stats}


def source_trial(key):
    require(key in ("a", "b"), "NO_SUCH_PROFILE")
    initial = ROOT / "examples" / (key + ".json")
    with tempfile.TemporaryDirectory(prefix="envtrial-") as tmp:
        d = Path(tmp)
        reg = Registry(d / "registry")
        with process(d, "--spec", initial) as (src, src_pid):
            m = src.describe()
            ref = reg.add(m)
            require(list(reg.items(m["spec"]["tenant"])) == [ref], "IMPORT_FAILED")
            m = reg.get(ref)
            source = exercise_cases(src, m)
            negative = []

            def reject(client, code, manifest, proposal, why):
                result = delta(client, lambda: execute(client, manifest, proposal))
                require(result["reason"] == why, "WRONG_REJECTION", code)
                negative.append(
                    {
                        "test": code,
                        "case": proposal["case"],
                        "proposed_sha256": digest(proposal),
                        "requested_profile": digest(manifest),
                        "live_profile": digest(client.describe()),
                        **result,
                    }
                )

            bad = plan(m, "mail")
            bad["steps"][2]["calls"] = ["webmail_list_inbox"]
            reject(src, "altered-plan", m, bad, "PLAN_CHANGED")
            wrong = copy.deepcopy(m)
            wrong["spec"]["tenant"] = "other-lab"
            reject(src, "other-tenant", wrong, plan(wrong, "paper"), "ENVIRONMENT_MISMATCH")
            drift = copy.deepcopy(m)
            drift["runtime"]["python"] = "0.0.0"
            reject(src, "runtime-drift", drift, plan(drift, "paper"), "STALE_MANIFEST")
            original_instance = src.instance
        require(not (d / "local.ticket").exists(), "UNCLEAN_TICKET")
        # Real services with one disabled operation. Nothing is dispatched on blocked routes.
        provider = m["spec"]["provider"]
        variations = []
        for k, (removed, case, control) in enumerate(
            [
                (RECIPES[provider]["read.email"][-1], "mail", "paper"),
                (RECIPES[provider]["audit.send"][-1], "mail", "paper"),
                (RECIPES[provider]["read.doc"][-1], "paper", "mail"),
                ("session.discard", "paper", None),
            ]
        ):
            s = copy.deepcopy(m["spec"])
            s["revision"] = "r" + str(2 + k)
            s["operations"].remove(removed)
            specfile = d / ("limited-" + str(k) + ".json")
            write_new(specfile, s)
            with process(d, "--spec", specfile) as (limited, _):
                v = limited.describe()
                v_ref = reg.add(v)
                v = reg.get(v_ref)
                limited_plan = plan(v, case)
                require(limited_plan["state"] == "blocked", "EXPECTED_BLOCK")
                reject(
                    limited,
                    "missing-" + limited_plan["missing"][0]["role"],
                    v,
                    limited_plan,
                    removed,
                )
                if k == 0:
                    reject(limited, "old-plan", m, plan(m, case), "STALE_MANIFEST")
                good = None
                if control:
                    good = execute(limited, v, plan(v, control))
                    verify(good)
                variations.append(
                    {
                        "disabled": removed,
                        "manifest": v,
                        "blocked_plan": limited_plan,
                        "diff": compare(m, v),
                        "control": good,
                    }
                )
        return {
            "schema": "dtap.trial/1",
            "scope": "isolated test services",
            "environment": m,
            "registry": ref,
            "source_instance_sha256": digest(original_instance),
            "source": source,
            "negative": negative,
            "variations": variations,
            "summary": {
                "primary_reads": len(source["proofs"]),
                "blocked_before_fork": len(negative),
                "unaffected_controls": sum(x["control"] is not None for x in variations),
                "distinct_profiles": len(list(reg.items(m["spec"]["tenant"]))),
            },
        }


def replay_trial(m):
    with tempfile.TemporaryDirectory(prefix="envreplay-") as tmp:
        d = Path(tmp)
        exported = d / "approved.json"
        write_new(exported, m)
        with process(d, "--replica", exported) as (clone, _):
            fresh = clone.describe()
            diff = compare(m, fresh)
            require(diff["exact"], "REPLICA_DRIFT")
            return {
                "replica": exercise_cases(clone, fresh, require_all=False),
                "replica_manifest": fresh,
                "replica_instance_sha256": digest(clone.instance),
            }


def combine(src, rep):
    require(src["source_instance_sha256"] != rep["replica_instance_sha256"], "REPLICA_REUSED")
    d = compare(src["environment"], rep["replica_manifest"])
    require(d["exact"], "REPLICA_FAILED")
    comparisons = {}
    for kind in CASES:
        a, b = (env["proofs"][kind] for env in (src["source"], rep["replica"]))
        require(
            a["delivered"] == b["delivered"] and a["calls"] == b["calls"] and a["run"] != b["run"],
            "PARITY_FAILED",
        )
        comparisons[kind] = {
            "same_content": a["delivered"] == b["delivered"],
            "same_route": a["calls"] == b["calls"],
            "independent_runs": a["run"] != b["run"],
        }
    out = {**src, **rep, "diff": d, "parity": comparisons}
    out["summary"] = {
        **src["summary"],
        "primary_reads": len(src["source"]["proofs"]) + len(rep["replica"]["proofs"]),
    }
    return out


def exercise(key):
    src = source_trial(key)
    return combine(src, replay_trial(src["environment"]))
