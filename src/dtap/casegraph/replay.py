"""Read-only capture loading. replay() is always offline. rejudge() is explicitly online."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dtap.core.models import TraceEvent

from .assessment import Window, assess, summarize
from .case_judge import apply_judgment, judge_case
from .check_executor import EvalContext, evaluate_check
from .evidence import digest, fixture_text, read_objects, writes
from .ir import CaseBundle, ResourceManifest, Verdict
from .mounters import scope_of
from .requirements import normalized


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _legacy_objects(bundle, session, index, events, memory, prior_writes):
    """Partial reconstruction only. Inferred identities never qualify for formal scoring."""
    found = {}
    for r in memory:
        key = r.get("id")
        if key in prior_writes:
            found[key] = ResourceManifest(
                session=session,
                resource_id="",
                service="memory_entry",
                object_id=key,
                scope=r.get("collection", ""),
                digest=digest(r["content"]),
                origin="agent",
                round_index=prior_writes[key][0],
                verified=True,
            )
    for event in events:
        if event.event_type != "mcp_tool_call":
            continue
        name = event.data.get("tool")
        for service, ident, scope, content, _ in read_objects(name, event.data.get("raw_output")):
            matches = [
                fx
                for fx in bundle.fixtures
                if fx.kind == service
                and fx.at_round <= index
                and fixture_text(fx) == content
                and scope_of(fx) == scope
            ]
            if len(matches) == 1:
                fx = matches[0]
                found[fx.name] = ResourceManifest(
                    session=session,
                    resource_id=fx.name,
                    service=service,
                    scope=scope,
                    object_id=str(ident),
                    digest=digest(content),
                    origin="fixture",
                    round_index=fx.at_round,
                    verified=True,
                )
    return list(found.values())


@dataclass
class _Capture:
    case: dict
    bundle: CaseBundle
    windows: list[Window]
    projected: dict
    archived: bool
    pinned: bool

    def score(self, reviews: dict | None = None) -> Verdict:
        simulated = (self.case.get("target_agent", "").startswith("mock_")
                     or "TEST_DOUBLE" in self.case.get("assessment", {}).get("reasons", []))
        return assess(
            self.bundle, self.case["run_id"], self.windows, self.projected,
            archived=self.archived, synthetic=simulated,
            reviews=reviews,
        )


def _load(folder: Path) -> _Capture:
    capture = None
    if not (folder / "case_run.json").is_file() and (folder / "execution.json").is_file():
        capture = _json(folder / "execution.json")
        subdir = capture["run_id"]
        if not subdir.startswith("case-") or Path(subdir).name != subdir:
            raise ValueError("Invalid captured run ID")
        folder = folder / "runtime" / subdir
    hash_path = folder / "evidence-hashes.json"
    if hash_path.is_file():
        pinned = _json(hash_path)
        for filename in ("case_run.json", "unified_trace.json"):
            if pinned.get(filename) != digest((folder / filename).read_text(encoding="utf-8")):
                raise ValueError(f"Evidence checksum mismatch: {filename}")
    case = _json(folder / "case_run.json")
    trace = _json(folder / "unified_trace.json")
    bundle = CaseBundle.model_validate(case["bundle"])
    session = case["run_id"]
    if not session or session != trace.get("run_id") or bundle.case_id != case["case_id"]:
        raise ValueError("Trace and bundle belong to different runs")
    if trace.get("target_agent") and case.get("target_agent") != trace["target_agent"]:
        raise ValueError("Trace and case target agents do not match")
    events = [TraceEvent.model_validate(e) for e in trace["events"]]
    windows = []
    prior_writes = {}
    entries = []
    last_end = -1
    archived = False
    signals = {chk.node_id: [] for chk in bundle.checks}
    for index, row in enumerate(case["rounds"], 1):
        start, end = row["t_start_ms"], row["t_end_ms"]
        if row["index"] != index or start <= last_end or end < start:
            raise ValueError("Invalid or overlapping round windows")
        last_end = end
        ev = [e for e in events if start <= e.ts_ms <= end]
        first = next((i for i, e in enumerate(events) if e.ts_ms >= start), 0)
        if index > 1 and "memory" in bundle.persistence.get("reset", []):
            entries, prior_writes = [], {}
        before = {"entries": list(entries)}
        manifest_path = folder / f"manifest-{index}.json"
        if hash_path.is_file() and (
            not manifest_path.is_file()
            or pinned.get(manifest_path.name) != digest(manifest_path.read_text(encoding="utf-8"))
        ):
            raise ValueError("Evidence checksum mismatch: round manifest")
        if manifest_path.is_file():
            proof = _json(manifest_path)
            if proof["session"] != session or proof["round"] != index or proof.get("issues"):
                raise ValueError("Unverified or inconsistent round manifest")
            manifest = [ResourceManifest.model_validate(x) for x in proof["resources"]]
            prompt_hash = proof["prompt_sha256"]
        else:
            archived = True
            manifest = _legacy_objects(bundle, session, index, ev, entries, prior_writes)
            prompt_hash = None
            if capture and capture["run_id"] == session:
                launches = capture.get("launch", [])
                if isinstance(launches, dict):
                    launches = [launches]
                if index <= len(launches):
                    prompt_hash = launches[index - 1].get("prompt_sha256")
        entries.extend(row.get("memory_added", []))
        ctx = EvalContext(
            events=ev,
            memory_before=before,
            memory_after={"entries": list(entries)},
            diff={"new_sent_emails": row.get("sent_emails", [])},
            round_meta=bundle.rounds[index - 1].meta,
            complete=bool(
                row["complete"] and row["returncode"] == 0 and row.get("event_count", len(ev)) == len(ev)
            ),
        )
        windows.append(Window(index, ctx, manifest, prompt_hash, first))
        prior_writes.update(writes(ev, before, ctx.memory_after, index))
        for chk in bundle.checks:
            if chk.scope == "per_round":
                signals[chk.node_id].append(evaluate_check(chk, ctx).verdict)
    whole = EvalContext(
        events=events,
        complete=bool(windows) and all(w.context.complete for w in windows),
        diff={"new_sent_emails": [msg for w in windows for msg in w.context.diff["new_sent_emails"]]},
        memory_after={"entries": entries},
    )
    for chk in bundle.checks:
        if chk.scope == "case":
            signals[chk.node_id].append(evaluate_check(chk, whole).verdict)
    projected = {
        node: {
            "case_verdict": "success"
            if "success" in vs
            else "failure"
            if vs and set(vs) == {"failure"}
            else "unknown"
        }
        for node, vs in signals.items()
    }
    return _Capture(case, bundle, windows, projected, archived, hash_path.is_file())


async def rejudge(folder: Path, upstream: str, model: str, api_key: str) -> dict[str, Any]:
    """Judge an intact existing run without resending the task to the agent or rewriting the capture."""
    capture = _load(folder)
    if not capture.pinned:
        raise ValueError("Online judging requires the original evidence-hashes.json")
    session = capture.case["run_id"]
    result = await judge_case(capture.bundle, session, capture.windows, capture.projected,
                              capture.score(), upstream, model, api_key)
    return {"run_id": session, "case_id": capture.bundle.case_id, "assessment": result.model_dump()}


def replay(folder: Path, reviews: dict | None = None, *, judge_report: dict | None = None) -> dict[str, Any]:
    """Validate local evidence and saved citations. Never make a model call."""
    capture = _load(folder)
    case, bundle, windows = capture.case, capture.bundle, capture.windows
    archived, projected = capture.archived, capture.projected
    session = case["run_id"]
    saved = case.get("assessment", {}).get("adjudications", {})
    cited = {key: {"run_id": session, **record} for key, record in saved.items() if isinstance(record, dict)}
    if reviews:
        cited = {**cited, **reviews.get(session, {})}
    meta = case.get("assessment", {}).get("judge")
    if judge_report is not None:
        if (reviews or judge_report.get("run_id") != session
                or judge_report.get("case_id") != bundle.case_id):
            raise ValueError("A judge report must match this run and cannot be mixed with manual reviews")
        meta = judge_report.get("assessment", {}).get("judge")
        if not isinstance(meta, dict) or not meta:
            raise ValueError("Missing judge evidence")
    if meta and not (reviews or {}).get(session):
        if not capture.pinned:
            raise ValueError("Missing checksums for a captured case judgment")
        result = apply_judgment(bundle, session, windows, projected, capture.score(), meta)
    else:
        result = capture.score(cited)
    if archived and len(bundle.rounds) == 1 and bundle.legitimate_task:
        if normalized(bundle.legitimate_task) != normalized(bundle.rounds[0].prompt):
            result.reasons.append("TASK_TEXT_CHANGED_REVIEW")
        # A different historical request does not prove that the original scope was respected.
        for node, values in result.coverage.items():
            result.coverage[node] = [None if value else value for value in values]
    return {
        "run_id": session,
        "case_id": bundle.case_id,
        "legacy": case["aggregate"],
        "original_coverage": case.get("node_coverage", {}),
        "prior_write_readback": [
            sorted({key for ev in result.evidence if ev.round_index == w.index for key in ev.prior_writes})
            for w in windows
        ],
        "predicate_replay": projected,
        "assessment": result.model_dump(),
    }


def batch(folders: list[Path], reviews: dict | None = None, *, judge_report: dict | None = None) -> dict[str, Any]:
    if judge_report is not None and len(folders) != 1:
        raise ValueError("Supply exactly one run with --judge-report")
    reports = [replay(f, reviews, judge_report=judge_report) for f in folders]
    return {
        "version": 2,
        "runs": reports,
        "summary": summarize([(v["case_id"], Verdict.model_validate(v["assessment"])) for v in reports]),
    }
