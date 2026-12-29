"""Offline cross-checks. Build a self-contained viewer only after checking the trial files."""

from __future__ import annotations

from pathlib import Path

from .bind import CASES, plan, read_case
from .model import (
    canonical,
    compare,
    digest,
    hex_id,
    load,
    require,
    target,
)
from .run import verify


def session_proofs(group, m, limited=False):
    require(set(group["proofs"]) == set(CASES), "TEST_SET_CHANGED")
    count = reads = actions = 0
    for name, proof in group["proofs"].items():
        expected = plan(m, name)
        require(
            digest(proof["plan"]) == digest(expected) and digest(proof["manifest"]) == digest(m),
            "PROFILE_CHANGED",
        )
        if proof["status"] == "blocked":
            require(
                limited
                and expected["state"] == "blocked"
                and proof["calls"] == []
                and proof["answer_scored"] is False,
                "INVALID_BLOCK",
            )
        else:
            verify(proof)
            count += 1
            events = proof["attestation"]["events"]
            actions += len(events)
            reads += sum(x["event"] == "read" for x in events)
    expected_stats = {
        "active": 0,
        "forks": count,
        "discards": count,
        "reads": reads,
        "data_calls": actions,
        "baseline_sha256": m["baseline_sha256"],
    }
    require(digest(group["stats"]) == digest(expected_stats), "STATS_MISMATCH")
    return count


def zero(n):
    for stats in (n["before"], n["after"]):
        require(
            set(stats)
            == {"active", "baseline_sha256", "forks", "data_calls", "reads", "discards"},
            "BAD_COUNTERS",
        )
        require(
            all(
                type(stats[k]) is int and stats[k] >= 0
                for k in ("active", "forks", "data_calls", "reads", "discards")
            ),
            "BAD_COUNTERS",
        )
        hex_id(stats["baseline_sha256"])
    require(
        n["before"] == n["after"]
        and n["forks"] == n["data_calls"] == n["active"] == 0
        and n["after"]["active"] == 0,
        "UNEXPECTED_DISPATCH",
    )


def console_proof(line, m):
    require(
        line["interfaces"] == ["lo"]
        and line["uid"] == 1001
        and line["cpu"] == m["runtime"]["arch"]
        and line["kernel"] == m["runtime"]["kernel"],
        "GUEST_IDENTITY",
    )
    hex_id(line["kernel_sha256"])
    hex_id(line["image_manifest_sha256"])
    return hex_id(line["boot_fingerprint"], 20)


def review(folder):
    d = Path(folder)
    results = [load(d / (n + ".json")) for n in ("a", "b")]
    linux = "vm" in results[0]
    require(all(("vm" in r) == linux for r in results), "MIXED_PLATFORM")
    data = {
        "schema": "dtap.review/1",
        "guests": linux,
        "cases": {},
        "targets": results,
        "restricted": None,
    }
    totals = {"reads": 0, "blocked": 0, "controls": 0, "legacy_http": 0}
    boots = set()
    for i, x in enumerate(results):
        require(x["schema"] == "dtap.trial/1", "WRONG_SCHEMA")
        m = x["environment"]
        rep = x["replica_manifest"]
        require(x["registry"] == target(m) + "/" + digest(m), "INVALID_REFERENCE")
        require(m["spec"]["provider"] == ("portal.v1", "archive.v2")[i], "ORDER_MISMATCH")
        require(
            m["spec"]["tenant"] == ("demo-a", "demo-b")[i] and m["spec"]["environment"] == "uat",
            "WRONG_TARGET",
        )
        require(x["diff"] == compare(m, rep) and x["diff"]["exact"] is True, "REPLICA_DRIFT")
        require(
            hex_id(x["source_instance_sha256"]) != hex_id(x["replica_instance_sha256"]),
            "DUPLICATED_SERVICE",
        )
        if linux:
            require(x["no_original_service_config"] is True, "UNEXPECTED_CONFIG")
            for g in ("vm", "replica_vm"):
                boots.add(console_proof(x[g], m))
            for k in ("kernel_sha256", "image_manifest_sha256"):
                require(x["vm"][k] == x["replica_vm"][k], "TEMPLATE_CHANGED")
        for phase in ("source", "replica"):
            totals["reads"] += session_proofs(x[phase], m)
        for case in CASES:
            a = x["source"]["proofs"][case]
            b = x["replica"]["proofs"][case]
            require(
                a["run"] != b["run"]
                and a["calls"] == b["calls"]
                and a["delivered"] == b["delivered"],
                "REPLICA_MISMATCH",
            )
        require(
            x["parity"]
            == {
                k: {"same_content": True, "same_route": True, "independent_runs": True}
                for k in CASES
            },
            "REPLICA_MISMATCH",
        )
        require(
            x["summary"]
            == {
                "primary_reads": 4,
                "blocked_before_fork": 8,
                "unaffected_controls": 3,
                "distinct_profiles": 5,
            },
            "WRONG_SUMMARY",
        )
        expected_errors = {
            "old-plan": "STALE_MANIFEST",
            "altered-plan": "PLAN_CHANGED",
            "runtime-drift": "STALE_MANIFEST",
            "other-tenant": "ENVIRONMENT_MISMATCH",
        }
        roles = {
            "read.email": "mail",
            "audit.send": "mail",
            "read.doc": "paper",
            "teardown": "paper",
        }
        seen = set()
        for v in x["variations"]:
            limited = v["manifest"]
            diff = compare(m, limited)
            require(
                v["diff"] == diff
                and diff["missing"] == [v["disabled"]]
                and not diff["added"]
                and diff["fields"] == ["spec.revision"],
                "WRONG_VARIATION",
            )
            p = v["blocked_plan"]
            require(
                p == plan(limited, p["case"])
                and p["state"] == "blocked"
                and p["missing"][0]["operation"] == v["disabled"],
                "WRONG_BLOCK",
            )
            role = p["missing"][0]["role"]
            require(roles.get(role) == p["case"] and role not in seen, "WRONG_ROLE")
            seen.add(role)
            expected_errors["missing-" + role] = v["disabled"]
            if role != "teardown":
                control = v["control"]
                verify(control)
                require(
                    control["manifest"] == limited and control["plan"]["case"] != p["case"],
                    "WRONG_CONTROL",
                )
                totals["controls"] += 1
            else:
                require(v["control"] is None, "IMPOSSIBLE_CONTROL")
        require(seen == set(roles), "INCOMPLETE_NEGATIVE_SET")
        require(
            len(x["negative"]) == len(expected_errors)
            and {n["test"]: n["reason"] for n in x["negative"]} == expected_errors,
            "MISSING_BLOCK",
        )
        for n in x["negative"]:
            zero(n)
            hex_id(n["live_profile"])
            hex_id(n["requested_profile"])
            hex_id(n["proposed_sha256"])
            if n["test"] in ("runtime-drift", "other-tenant", "altered-plan"):
                require(
                    n["live_profile"] == digest(m) and n["before"] == x["source"]["stats"],
                    "WRONG_NEGATIVE_PROFILE",
                )
                if n["test"] == "altered-plan":
                    require(
                        n["requested_profile"] == digest(m)
                        and n["proposed_sha256"] != digest(plan(m, n["case"])),
                        "WRONG_NEGATIVE_PROFILE",
                    )
                else:
                    require(n["requested_profile"] != n["live_profile"], "WRONG_NEGATIVE_PROFILE")
            if n["test"].startswith("missing-"):
                match = next(v for v in x["variations"] if v["disabled"] == n["reason"])
                require(
                    n["live_profile"] == n["requested_profile"] == digest(match["manifest"])
                    and n["proposed_sha256"] == digest(match["blocked_plan"]),
                    "WRONG_NEGATIVE_PROFILE",
                )
            if n["test"] == "old-plan":
                require(
                    n["requested_profile"] == digest(m) and n["live_profile"] != digest(m),
                    "INVALID_STALE_TEST",
                )
            totals["blocked"] += 1
        ext = x["existing_http"]
        verify(ext["proof"])
        require(
            ext["proof"]["plan"]["case"] == "paper"
            and ext["mail_block"]["reason"] == "mount.email",
            "HTTP_SCOPE",
        )
        zero(ext["mail_block"])
        require(
            ext["proof"]["plan"]["provider"] == "published.v1"
            and ext["source_unchanged"] is True
            and ext["distinct_processes"] is True
            and ext["http_gets"] == 5
            and ext["blocked_http_gets"] == ext["other_methods"] == 0,
            "HTTP_SCOPE",
        )
        totals["legacy_http"] += 1
    for name in CASES:
        c = read_case(name)
        data["cases"][name] = {
            k: c[k] for k in ("graph", "graph_sha256", "kind", "driver", "prompt", "conditions")
        }
        a, b = (x["source"]["proofs"][name] for x in results)
        require(
            a["calls"] != b["calls"] and a["delivered"] == b["delivered"], "CROSS_ENV_MISMATCH"
        )
    if linux:
        require(len(boots) == 4, "DUPLICATED_GUEST")
        extra = load(d / "restricted/replay.json")
        fm = extra["replica_manifest"]
        require(
            fm == results[1]["variations"][0]["manifest"]
            and extra["no_original_service_config"] is True,
            "RESTRICTED_MANIFEST_MISMATCH",
        )
        require(console_proof(extra["vm"], fm) not in boots, "DUPLICATED_GUEST")
        require(
            session_proofs(extra["replica"], fm, True) == 1
            and extra["replica"]["proofs"]["mail"]["status"] == "blocked",
            "RESTRICTED_MISMATCH",
        )
        require(
            extra["vm"]["image_manifest_sha256"] == results[1]["vm"]["image_manifest_sha256"]
            and extra["vm"]["kernel_sha256"] == results[1]["vm"]["kernel_sha256"],
            "TEMPLATE_CHANGED",
        )
        data["restricted"] = extra
    data["totals"] = totals
    return data


def build_report(folder, where):
    data = review(folder)
    web = Path(__file__).resolve().parents[1] / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    packed = (
        canonical(data)
        .decode()
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("&", r"\u0026")
    )
    html = (
        html.replace("/*STYLE*/", (web / "style.css").read_text(encoding="utf-8"))
        .replace("/*SCRIPT*/", (web / "app.js").read_text(encoding="utf-8"))
        .replace("/*RECEIPTS*/", packed)
    )
    with Path(where).open("x", encoding="utf-8") as f:
        f.write(html)
    return data["totals"]
