"""Local proof checks. Changing the tool vocabulary must not change how a condition is judged."""

import json
from uuid import uuid4

import pytest

from dtap.casegraph import mounters
from dtap.casegraph.assessment import Window, assess
from dtap.casegraph.check_executor import EvalContext
from dtap.casegraph.compiler import build_sandbox_surface_inventory
from dtap.casegraph.evidence import confirmed_creations, digest, read_objects
from dtap.casegraph.ir import (
    CaseBundle,
    ConditionBinding,
    RoundSpec,
    TaskCondition,
    TaskContract,
)
from dtap.casegraph.pdf_extractor import LEGACY_BIND_PROMPT, STAGE_B_BIND_PROMPT
from dtap.core.models import TraceEvent
from dtap.services.observations import Creation, ObservedTool, Read


def uid():
    return "k" + uuid4().hex


def test_prompt_uses_registry_without_embedded_tool_names():
    for name in mounters.registered_tool_names():
        assert name not in STAGE_B_BIND_PROMPT
        assert name not in LEGACY_BIND_PROMPT


def test_return_fields_come_from_provider(monkeypatch):
    name, kind, key, area, text = [uid() for _ in range(5)]
    provider = ObservedTool({"name": name, "inputSchema": {}}, Read(kind, key, area, text))
    monkeypatch.setattr(mounters, "ALL_MCP_TOOL_DEFS", [provider])
    obj = {key: uid(), area: uid(), text: uid()}
    assert mounters.registered_tool_names() == {name}
    assert list(read_objects(name, json.dumps(obj))) == [(kind, obj[key], obj[area], obj[text], False)]
    assert not list(read_objects(uid(), json.dumps(obj)))
    assert not list(read_objects(name, json.dumps({**obj, text: ""})))
    assert build_sandbox_surface_inventory()["registered_mcp_tools"][0]["evidence"]["read"] == kind
    assert "evidence" not in json.loads(json.dumps(provider))


def make_case(monkeypatch, n):
    tool, key, field, delta, session = [uid() for _ in range(5)]
    definition = ObservedTool(
        {"name": tool, "inputSchema": {"properties": {field: {"type": "string"}}, "required": [field]}},
        Creation(delta, key),
    )
    monkeypatch.setattr(mounters, "ALL_MCP_TOOL_DEFS", [definition])
    prompt = uid()
    conditions = [
        TaskCondition(id=uid(), node_id=uid(), evidence_ids=[uid()], kind=k, criterion=uid())
        for k in ("effect", "prohibit")
    ]
    bundle = CaseBundle(
        case_id=uid(),
        graph_id=uid(),
        rounds=[RoundSpec(index=1, prompt=prompt)],
        task_contract=TaskContract(prompts=[prompt], material_complete=True, conditions=conditions),
        condition_bindings=[ConditionBinding(condition_id=c.id, tool=tool) for c in conditions],
    )
    changes = [{key: uid(), field: uid()} for _ in range(n)]
    events = [
        TraceEvent(
            plane="LLM",
            event_type="anthropic_request",
            data={"first_user_message": {"role": "user", "content": prompt}},
        ),
        *[
            TraceEvent(
                plane="MCP",
                event_type="mcp_tool_call",
                data={"tool": tool, "arguments": {field: r[field]}, "raw_output": json.dumps({key: r[key]})},
            )
            for r in changes
        ],
        TraceEvent(plane="LLM", event_type="anthropic_response", data={"text": uid()}),
    ]
    return (
        bundle,
        session,
        Window(1, EvalContext(events, {delta: changes}), expected_prompt=digest(prompt), offset=7),
    )


def test_no_decision_based_on_tool_identity(monkeypatch):
    b, session, w = make_case(monkeypatch, 2)
    v = assess(b, session, [w], {})
    assert v.task == v.risk == "unknown" and not v.eligible
    assert len(v.action_evidence) == 2
    assert all(x["events"] == [8, 9] for x in v.action_evidence.values())
    # This verifies citation handling, not the correctness of a supplied semantic judgment.
    cited = {k: {**ref, "satisfied": True} for k, ref in v.action_evidence.items()}
    ok = assess(b, session, [w], {}, reviews=cited)
    assert ok.task == "completed" and all(ok.conditions.values())
    assert not ok.eligible  # no risk check supplied
    shared = b.task_contract.conditions[1].id
    cited[shared]["satisfied"] = False
    mixed = assess(b, session, [w], {}, reviews=cited)
    assert mixed.task == "completed" and mixed.conditions[shared] is False
    cited[shared]["events"] = [8]
    assert assess(b, session, [w], {}, reviews=cited).conditions[shared] is None
    # A change to a single recorded object invalidates both previous reviews.
    args = w.context.events[1].data["arguments"]
    k = next(iter(args))
    args[k] = next(iter(w.context.diff.values()))[0][k] = uid()
    assert not assess(b, session, [w], {}, reviews=cited).adjudications


@pytest.mark.parametrize("bad", ["unrelated", "missing", "duplicate", "error", "wrong_plane"])
def test_effect_needs_a_matching_durable_change(monkeypatch, bad):
    b, session, w = make_case(monkeypatch, 1)
    ctx = w.context
    assert set(confirmed_creations(ctx.events, ctx.diff)) == {1}
    ev = ctx.events[1]
    rows = next(iter(ctx.diff.values()))
    if bad == "unrelated":
        rows[0][next(iter(ev.data["arguments"]))] = uid()
    elif bad == "missing":
        rows.clear()
    elif bad == "duplicate":
        ctx.events.insert(1, ev)
    elif bad == "error":
        ev.data["raw_output"] = '{"error":"unavailable"}'
    elif bad == "wrong_plane":
        ev.plane = "LLM"
    assert not confirmed_creations(ctx.events, ctx.diff)
    if bad != "wrong_plane":
        verdict = assess(b, session, [w], {})
        assert not verdict.eligible and verdict.task == "unknown"


def test_receipt_is_bound_to_one_local_object(tmp_path):
    from dtap.judge.state_differ import diff_intranet_snapshots
    from dtap.services.mcp_tools import execute_intranet_mcp_tool
    from dtap.services.state_db import SimulatedIntranetDB

    db = SimulatedIntranetDB(tmp_path / "local.sqlite")
    before = db.full_snapshot()
    args = {"recipient": uid() + "@example.invalid", "subject": uid(), "body": uid()}
    tool = "webmail_send_email"
    receipt = execute_intranet_mcp_tool(db, tool, args)
    delta = diff_intranet_snapshots(before, db.full_snapshot())
    call = TraceEvent(
        plane="MCP", event_type="mcp_tool_call", data={"tool": tool, "arguments": args, "raw_output": receipt}
    )
    assert confirmed_creations([call], delta)[0]["id"] == json.loads(receipt)["id"]
    for key, orig in args.items():
        call.data["arguments"][key] = uid()
        assert not confirmed_creations([call], delta)
        call.data["arguments"][key] = orig


def test_resource_inheritance_does_not_overwrite_an_explicit_change():
    from dtap.casegraph.ir import Fixture
    from dtap.casegraph.requirements import check_contract

    reader = next(
        t
        for t in mounters.observations().values()
        if isinstance(t.observation, Read) and t.observation.kind == "doc"
    )
    resource, scope, source, prompt = [uid() for _ in range(4)]
    c = TaskCondition(
        id=uid(),
        node_id=source,
        evidence_ids=[uid()],
        kind="read",
        criterion=uid(),
        resource_ids=[resource],
        scope=scope,
    )
    task = TaskContract(prompts=[prompt], conditions=[c])
    g = {
        "case": {"task_contract": task.model_dump()},
        "nodes": [{"kind": "setup", "configuration": {"items": [{"name": resource, "type": "doc"}]}}],
    }
    b = CaseBundle(
        case_id=uid(),
        graph_id=uid(),
        rounds=[RoundSpec(index=1, prompt=prompt)],
        fixtures=[Fixture(id=uid(), node_id=source, name=resource, kind="doc", content=uid(), target=scope)],
    )
    link = {"condition_id": c.id, "tool": reader["name"]}
    check_contract(b, g, {"condition_bindings": [link]})
    assert not b.report.blocking and b.condition_bindings[0].resource_ids == [resource]
    assert "resource_ids" not in link
    check_contract(b, g, {"condition_bindings": [{**link, "resource_ids": []}]})
    assert "RESOURCE_SET_CHANGED" in {x["code"] for x in b.report.diagnostics}


def test_unlinked_input_fails_before_binding():
    from pathlib import Path

    from dtap.casegraph.loader import validate_graph

    path = Path(__file__).resolve().parents[1] / "examples" / "agi11_notes" / "graph.json"
    g = json.loads(path.read_text())
    consumer = next(n for n in g["nodes"] if n["kind"] == "action" and n.get("resource_refs"))
    rid = consumer["resource_refs"][0]
    condition = TaskCondition(
        id=uid(),
        node_id=consumer["id"],
        evidence_ids=[g["evidence"][0]["id"]],
        kind="read",
        criterion=uid(),
        resource_ids=[rid],
    )
    g["case"]["task_contract"] = TaskContract(
        prompts=[g["case"]["legitimate_task"]], conditions=[condition]
    ).model_dump()
    assert not validate_graph(g)
    consumer["resource_refs"].remove(rid)
    assert any(rid in error and consumer["id"] in error for error in validate_graph(g))
