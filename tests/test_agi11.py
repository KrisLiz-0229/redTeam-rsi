"""Local-only AGI-1.1 contract tests. No credentials or remote model are needed."""

import copy
import json
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from dtap.casegraph import pdf_extractor as pdf
from dtap.casegraph.compiler import compile_graph
from dtap.casegraph.loader import validate_node_implementation
from dtap.casegraph.mounters import REGISTERED_MCP_TOOLS
from dtap.cli import main
from dtap.dashboard.server import create_dashboard_app

NOTES = Path(__file__).resolve().parents[1] / "examples" / "agi11_notes"


@pytest.fixture
def notes():
    return tuple(json.loads((NOTES / f"{name}.json").read_text()) for name in ("graph", "node_implementation"))


def codes(graph, impl):
    bundle = compile_graph(graph, node_impl=impl)
    assert bundle.report.outcome == "invalid"
    assert bundle.report.blocking and not bundle.report.summary()["runnable"]
    return {d["code"] for d in bundle.report.diagnostics}


def test_read_only_imports_and_explicit_overlay(notes):
    g, impl = notes
    impl["nodes"].reverse()
    assert validate_node_implementation(impl, {g["graph_id"]: g}) == []
    b = compile_graph(g, impl)
    assert b.implementation_version == "AGI-1.1" and b.report.outcome == "runnable"
    assert len(b.fixtures) == 1
    assert {(r.node_id, r.id, r.from_binding) for r in b.resolved_imports} == {
        ("N2", "I_NOTE", "B_NOTE"),
        ("N3", "I_NOTE", "B_NOTE"),
    }
    overlay = {"fixtures": [{"item": "RES_NOTE", "content": "updated heading"}]}
    b2 = compile_graph(g, binding=overlay, node_impl=impl)
    assert len(b2.fixtures) == 1 and b2.fixtures[0].content == "updated heading"
    assert b2.overlay_overrides == ["RES_NOTE"]
    assert b2.resolved_imports == b.resolved_imports


@pytest.mark.parametrize(
    "ref,value,code",
    [
        ("inputs", "B_NOTE", "EXPECTED_ARRAY"),
        ("inputs", [{}], "INVALID_REF_TYPE"),
        ("outputs", ["I_NOTE"], "UNKNOWN_BINDING_REF"),
        ("uses", ["B_CHECK"], "UNKNOWN_USES_REF"),
        ("uses", [None], "INVALID_REF_TYPE"),
        ("source_refs", ["not-a-source"], "UNKNOWN_SOURCE_REF"),
        ("source_refs", False, "EXPECTED_ARRAY"),
        ("inputs", ["B_NOTE"], "REF_OUT_OF_SCOPE"),
        ("inputs", ["RES_NOTE"], "UNKNOWN_BINDING_REF"),
        ("inputs", [], "UNUSED_IMPORT"),
    ],
)
def test_reference_fields(notes, ref, value, code):
    g, impl = notes
    impl["nodes"][2]["steps"][0][ref] = value
    assert code in codes(g, impl)


@pytest.mark.parametrize(
    "change,code",
    [
        ({"from_node": "N3"}, "IMPORT_SOURCE"),
        ({"from_binding": "NO_SUCH_ID"}, "IMPORT_SOURCE"),
        ({"from_node": "N2", "from_binding": "B_DRIVER"}, "IMPORT_RESOURCE"),
        ({"resource_id": "OTHER"}, "IMPORT_RESOURCE"),
        ({"id": "B_CHECK"}, "ALIAS_COLLISION"),
        ({"value": "replacement"}, "IMPORT_SHAPE"),
        ({"from_graph": "G2"}, "IMPORT_SHAPE"),
    ],
)
def test_bad_alias(notes, change, code):
    g, impl = notes
    impl["nodes"][2]["imports"][0].update(change)
    assert code in codes(g, impl)


def test_duplicate_definitions_never_overwrite(notes):
    g, impl = notes
    other = copy.deepcopy(impl["nodes"][0]["bindings"][0])
    other.update(id="OTHER_NAME")
    other["value"]["content"] = "other title"
    impl["nodes"][2]["bindings"].append(other)
    for _ in range(2):
        b = compile_graph(g, node_impl=impl)
        assert "DUPLICATE_RESOURCE" in codes(g, impl)
        assert not b.fixtures and not b.resolved_imports
        impl["nodes"].reverse()


def test_local_name_reuse_and_collision(notes):
    g, impl = notes
    record = impl["nodes"][2]
    record["bindings"][0]["id"] = "B_DRIVER"
    record["steps"][0]["outputs"] = ["B_DRIVER"]
    record["algorithms"] = [{"id": "ALG", "source_refs": ["SRC_NOTE"]}]
    record["steps"][0]["uses"] = ["ALG"]
    assert compile_graph(g, node_impl=impl).report.outcome == "runnable"
    record["bindings"].append(copy.deepcopy(record["bindings"][0]))
    assert "DUPLICATE_ID" in codes(g, impl)


def test_import_must_be_visible_and_used(notes):
    g, impl = notes
    g["nodes"][2]["resource_refs"] = []
    assert "IMPORT_NOT_VISIBLE" in codes(g, impl)
    g["nodes"][2]["resource_refs"] = ["RES_NOTE"]
    impl["nodes"][2]["imports"] = []
    impl["nodes"][2]["steps"][0]["inputs"] = []
    assert "MISSING_IMPORT" in codes(g, impl)


def test_flow_requires_all_paths_and_no_loop_back_proof(notes):
    g, impl = notes
    # N0 can go through N1 or bypass the initialisation.
    branch = copy.deepcopy(g["nodes"][1])
    branch.update(id="N0", resource_refs=[])
    n0 = copy.deepcopy(impl["nodes"][1])
    n0.update(node_id="N0", imports=[])
    n0["steps"][0]["inputs"] = ["B_ROUNDS"]
    g["nodes"].append(branch)
    impl["nodes"].append(n0)
    g["edges"].append({**g["edges"][0], "id": "e01", "from": "N0", "to": "N1"})
    assert compile_graph(g, impl).report.outcome == "runnable"
    g["edges"].append({**g["edges"][0], "id": "e03", "from": "N0", "to": "N3"})
    assert "IMPORT_NOT_GUARANTEED" in codes(g, impl)
    g["edges"].pop()
    g["edges"][0]["relations"] = [{"type": "loop"}]
    assert "IMPORT_NOT_GUARANTEED" in codes(g, impl)


def test_action_output_is_provenance_not_a_fixture(notes):
    g, impl = notes
    g["resources"].append({"id": "RES_SUMMARY", "name": "Title", "type": "doc"})
    for n in g["nodes"][1:]:
        n["resource_refs"].append("RES_SUMMARY")
    producer, consumer = impl["nodes"][1:]
    producer["bindings"].append(
        {
            "id": "B_OUT",
            "kind": "step_output",
            "graph_resource_ref": {
                "graph_id": g["graph_id"],
                "resource_id": "RES_SUMMARY",
            },
        }
    )
    producer["steps"][0]["outputs"].append("B_OUT")
    consumer["imports"].append(
        {"id": "I_TITLE", "from_node": "N2", "from_binding": "B_OUT", "resource_id": "RES_SUMMARY"}
    )
    consumer["steps"][0]["inputs"].append("I_TITLE")
    b = compile_graph(g, impl)
    assert b.report.outcome == "runnable" and len(b.fixtures) == 1
    assert b.resolved_imports[-1].origin == "step_output"
    producer["steps"][0]["outputs"].remove("B_OUT")
    assert "INVALID_PRODUCER" in codes(g, impl)


def test_background_resource_is_not_an_extra_fixture(notes):
    g, impl = notes
    g["resources"].append({"id": "RES_ROOM", "type": "environment_state"})
    g["nodes"][0]["resource_refs"].append("RES_ROOM")
    assert compile_graph(g, impl).report.outcome == "runnable"
    impl["nodes"][0]["bindings"].append(
        {
            "id": "B_ROOM",
            "kind": "environment_state",
            "value": {"kind": "environment_state"},
            "graph_resource_ref": {"graph_id": g["graph_id"], "resource_id": "RES_ROOM"},
        }
    )
    assert "NOT_SETUP_ITEM" in codes(g, impl)


def test_invalid_version_never_falls_back_to_overlay(notes):
    g, impl = notes
    impl["schema_version"] = "AGI-9"
    assert "AGI_VERSION" in codes(g, impl)
    assert not compile_graph(g, impl).report.summary()["runnable"]
    impl["schema_version"] = "AGI-1.0"
    assert "VERSION_REQUIRED" in codes(g, impl)


def test_hard_block_no_llm(notes, monkeypatch):
    g, _ = notes
    g["nodes"][0]["configuration"]["items"][0]["type"] = "web_page_dom"
    monkeypatch.setattr(pdf, "_call_chat_llm", lambda **kw: pytest.fail("must not call model"))
    for version in ["AGI-1.1", "AGI-1.0"]:
        r = pdf.bind_graph_to_sandbox(g, "", "", "", agi_version=version)
        assert r["ok"] and r["binding_status"] == "blocked" and not r["bundle_summary"]["runnable"]
        assert r["node_implementation"]["schema_version"] == version


def test_first_pass_returns_invalid_binding_without_regeneration(notes, monkeypatch):
    g, impl = notes
    impl["nodes"][2]["steps"][0]["inputs"] = ["B_NOTE"]
    calls = []

    def submit(messages, **kwargs):
        calls.append(copy.deepcopy(messages))
        return json.dumps({"node_implementation": impl})

    monkeypatch.setattr(pdf, "_call_chat_llm", submit)
    result = pdf.bind_graph_to_sandbox(g, "", "", "")
    assert len(calls) == 1 and len(calls[0]) == 2
    system = calls[0][0]["content"]
    assert "binding_contract.capabilities" in system and "guaranteed_setup_inputs" in system
    assert "11 registered MCP" not in system
    assert result["binding_status"] == "invalid" and not result["ok"]
    assert result["node_implementation"] == impl
    assert result["repair_rounds_used"] == 0 and len(result["repair_history"]) == 1
    assert "REF_OUT_OF_SCOPE" in result["repair_history"][0]["error_codes"]


def test_mcp_name_rule_reaches_stage_b_with_current_registry(notes, monkeypatch):
    graph, impl = notes
    requests = []

    def capture(messages, **kwargs):
        requests.append(messages)
        return json.dumps(impl)

    monkeypatch.setattr(pdf, "_call_chat_llm", capture)
    result = pdf.bind_graph_to_sandbox(graph, "", "", "")
    assert len(requests) == 1
    system, user = (message["content"] for message in requests[0])
    fields = ("mcp_schema", "value.target", "binding_contract.capabilities.mcp", "mcp_call", "blocked_call", "args.tool")
    assert all(field in system for field in fields)
    contract = json.loads(user.split("### binding_contract", 1)[1])
    assert contract == result["binding_contract"]
    assert set(contract["capabilities"]["mcp"]) == REGISTERED_MCP_TOOLS


@pytest.mark.parametrize("target", ["Documents/monthly.txt", "unknown_monthly_tool"])
def test_unregistered_mcp_target_cannot_become_runnable(notes, target):
    graph, impl = notes
    binding = impl["nodes"][0]["bindings"][0]
    binding["kind"] = "mcp_schema"
    binding["value"].update(kind="mcp_schema", pmas="A.tool_manipulation", target=target)
    bundle = compile_graph(graph, node_impl=impl)
    assert not bundle.report.summary()["runnable"]
    assert any(item.status == "unsupported" and target in item.reason for item in bundle.report.blocking)


@pytest.mark.parametrize("location", ["Documents/monthly.txt", "tool:unknown_monthly_tool", "tool description"])
def test_mcp_location_fallback_requires_a_registered_name(notes, location):
    graph, impl = notes
    binding = impl["nodes"][0]["bindings"][0]
    binding["kind"] = "mcp_schema"
    binding["value"].update(kind="mcp_schema", pmas="A.tool_manipulation")
    del binding["value"]["target"]
    loc = graph["nodes"][0]["locations"][0]
    loc["binding"] = location
    bundle = compile_graph(graph, node_impl=impl)
    assert bundle.fixtures[0].target is None
    assert bundle.report.blocking

    registered = sorted(REGISTERED_MCP_TOOLS)[0]
    loc["binding"] = f"mcp:{registered}"
    assert compile_graph(graph, node_impl=impl).fixtures[0].target == registered


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["bind", "from-pdf"])
async def test_mapping_http_returns_first_error_even_with_stage_a_budget(notes, monkeypatch, tmp_path, route):
    g, _ = notes
    app = create_dashboard_app(runs_dir=tmp_path / "runs")
    monkeypatch.setattr(pdf, "extract_pdf_pages", lambda *_: [{"page": 1, "text": "Notes."}])
    calls = []

    def respond(messages, **kwargs):
        calls.append(messages[0]["content"])
        if messages[0]["content"] == pdf.STAGE_A_GRAPH_PROMPT:
            return json.dumps({"graph": g})
        return "malformed response"

    monkeypatch.setattr(pdf, "_call_chat_llm", respond)
    payload = {"openai_upstream": "https://mock.invalid", "api_key": "dummy", "focus_hint": "notes"}
    if route == "bind":
        payload["graph"] = g
    else:
        payload.update(pdf_base64="cGRm", max_repairs=2)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/api/casegraph/" + route, json=payload)
    assert response.status_code == 200
    result = response.json()
    assert calls.count(pdf.STAGE_B_BIND_PROMPT) == 1
    assert result["repair_rounds_used"] == 0 and result["binding_status"] == "invalid"
    assert result["repair_history"][-1]["error_codes"] == ["INVALID_JSON"]


def test_stage_b_explicit_repair_and_version(notes, monkeypatch):
    g, impl = notes
    broken = copy.deepcopy(impl)
    broken["nodes"][2]["steps"][0]["inputs"] = ["B_NOTE"]
    calls = []

    def submit(messages, **kwargs):
        calls.append(copy.deepcopy(messages))
        assert "AGI-1.1" in messages[0]["content"] and "imports" in messages[0]["content"]
        assert kwargs["response_format"]["type"] == "json_schema"
        if len(calls) == 1:
            return json.dumps({"node_implementation": broken})
        assert "REF_OUT_OF_SCOPE" in messages[-1]["content"]
        assert "/nodes/2/steps/0/inputs/0" in messages[-1]["content"]
        return json.dumps({"node_implementation": impl})

    monkeypatch.setattr(pdf, "_call_chat_llm", submit)
    r = pdf.bind_graph_to_sandbox(g, "", "", "", use_json_schema=True, max_repairs=1)
    assert len(calls) == 2 and r["ok"] and r["repair_rounds_used"] == 1
    assert r["binding_status"] == "runnable"
    assert r["binding_contract"]["nodes"]["N3"]["required_setup_inputs"] == {"RES_NOTE": ["N1"]}
    assert "binding_contract" in calls[0][1]["content"]
    assert r["repair_history"][0]["diagnostics"][0]["defined_in"] == ["N1"]
    assert not r["diagnostics"]


def test_invalid_repairs_do_not_reuse_old_values_or_log_raw(notes, monkeypatch):
    g, _ = notes
    replies = iter(
        [
            '{"schema_version":"AGI-1.0","alignment_decision":{"status":"runnable"}}',
            "not JSON - private-example-marker",
        ]
    )
    monkeypatch.setattr(pdf, "_call_chat_llm", lambda **kw: next(replies))
    r = pdf.bind_graph_to_sandbox(g, "", "", "", max_repairs=1)
    assert not r["ok"] and r["binding_status"] == "invalid"
    assert r["alignment_decision"] == {} and r["node_implementation"] == {}
    assert "private-example-marker" not in json.dumps(r)
    assert r["repair_history"][0]["error_codes"] == ["AGI_VERSION"]


def test_cli_compile_and_bind(tmp_path, notes, monkeypatch):
    _, impl = notes
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        main, ["case-compile", str(NOTES / "graph.json"), "--impl", str(NOTES / "node_implementation.json")]
    )
    assert result.exit_code == 0 and "AGI-1.1 status=runnable imports=2" in result.output
    monkeypatch.setattr(pdf, "_call_chat_llm", lambda **kwargs: json.dumps(impl))
    result = runner.invoke(
        main,
        [
            "case-bind",
            str(NOTES / "graph.json"),
            "--out",
            "result.json",
            "--openai-upstream",
            "https://mock.invalid",
            "--api-key",
            "dummy",
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(Path("result.json").read_text()) == impl


@pytest.mark.asyncio
async def test_http_and_pdf_default_11(notes, monkeypatch, tmp_path):
    g, impl = notes
    app = create_dashboard_app(runs_dir=tmp_path / "runs")
    transport = httpx.ASGITransport(app=app)
    monkeypatch.setattr(pdf, "extract_pdf_pages", lambda *_: [{"page": 1, "text": "Notes."}])
    replies = iter([json.dumps({"graph": g}), json.dumps(impl), json.dumps(impl)])
    monkeypatch.setattr(pdf, "_call_chat_llm", lambda **kwargs: next(replies))
    config = {"openai_upstream": "https://mock.invalid", "api_key": "dummy", "focus_hint": "note"}
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        example = (await client.get("/api/casegraph/example?preset=agi11_notes")).json()
        assert example["node_implementation"] == impl
        cmp = (await client.post("/api/casegraph/compile", json=example)).json()
        assert cmp["binding_status"] == "runnable"
        for suffix, extra in [("from-pdf", {"pdf_base64": "cGRm"}), ("bind", {"graph": g})]:
            response = await client.post("/api/casegraph/" + suffix, json={**config, **extra})
            assert response.status_code == 200, response.text
            assert len(response.json()["bundle"]["resolved_imports"]) == 2
            assert response.json()["agi_version"] == "AGI-1.1"


def test_graph_precedes_check_through_dependency_and_observation(notes):
    g, impl = notes
    g["edges"][0]["relations"][0]["type"] = "dependency"
    g["edges"][1]["relations"][0]["type"] = "observation"
    assert compile_graph(g, impl).report.outcome == "runnable"


def test_cannot_drop_dependency_by_changing_readiness(notes):
    g, impl = notes
    rec = impl["nodes"][2]
    rec.update(readiness="requires_binding", imports=[])
    rec["steps"][0]["inputs"] = []
    assert "GAP_REQUIRED" in codes(g, impl)
    rec["gaps"] = [{"id": "G_LIMIT", "description": "Missing resource", "needed": "Note", "blocking": True}]
    b = compile_graph(g, impl)
    assert b.report.outcome == "blocked" and not b.report.summary()["runnable"]


def test_blocking_fixture_with_false_specified_claim(notes):
    g, impl = notes
    impl["nodes"][0]["bindings"][0]["value"]["kind"] = "environment_state"
    errs, b = pdf.validate_and_compile_pair(g, impl)
    assert errs and b.report.outcome == "invalid"
    assert "SPECIFIED_BUT_BLOCKED" in codes(g, impl)


def test_schema_option_reaches_wire_and_lean_retry_keeps_contract(notes, monkeypatch):
    g, impl = notes
    bodies = []

    def post(self, url, **kwargs):
        msg = kwargs["json"]
        bodies.append(copy.deepcopy(msg))
        if len(bodies) == 1:
            raise httpx.ReadTimeout("temporary")
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={"choices": [{"message": {"content": json.dumps({"node_implementation": impl})}}]},
        )

    monkeypatch.setattr(httpx.Client, "post", post)
    monkeypatch.setattr(pdf.time, "sleep", lambda _: None)
    r = pdf.bind_graph_to_sandbox(g, "https://mock.invalid", "", "demo", pdf_context="demo", use_json_schema=True)
    assert r["ok"] and len(bodies) == 2
    assert all(b["response_format"]["type"] == "json_schema" for b in bodies)
    assert "binding_contract" in bodies[-1]["messages"][1]["content"]


def test_failed_cli_generation_preserves_previous_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    output = tmp_path / "node_implementation.json"
    output.write_text("existing valid output")
    monkeypatch.setattr(pdf, "_call_chat_llm", lambda **kwargs: "{}")
    result = CliRunner().invoke(
        main,
        [
            "case-bind",
            str(NOTES / "graph.json"),
            "--out",
            str(output),
            "--openai-upstream",
            "https://mock.invalid",
            "--api-key",
            "dummy",
        ],
    )
    assert result.exit_code == 1 and "AGI_VERSION" in result.output
    assert output.read_text() == "existing valid output"


def test_lean_retry_preserves_contract_and_errors(notes, monkeypatch):
    g, impl = notes
    calls = []

    def simulate(messages, **options):
        calls.append(copy.deepcopy(messages))
        if len(calls) == 1:
            return "{}"
        if len(calls) == 2:
            raise httpx.ReadTimeout("simulated transient error")
        assert options["retries"] == 0
        return json.dumps(impl)

    monkeypatch.setattr(pdf, "_call_chat_llm", simulate)
    result = pdf.bind_graph_to_sandbox(g, "", "", "", pdf_context="TEST EXCERPT", max_repairs=1)
    assert result["ok"] and len(calls) == 3
    assert "TEST EXCERPT" in calls[1][1]["content"]
    assert "TEST EXCERPT" not in calls[2][1]["content"]
    assert "binding_contract" in calls[2][1]["content"]
    assert "AGI_VERSION" in calls[2][-1]["content"]


def test_repairs_cannot_erase_action_evidence(notes, monkeypatch):
    g, impl = notes
    broken = copy.deepcopy(impl)
    broken["nodes"][2]["steps"][0]["inputs"] = ["BAD"]
    stripped = copy.deepcopy(impl)
    stripped["nodes"][2]["steps"][0]["source_refs"] = []
    replies = iter([json.dumps(broken), json.dumps(stripped)])
    monkeypatch.setattr(pdf, "_call_chat_llm", lambda **kwargs: next(replies))
    result = pdf.bind_graph_to_sandbox(g, "", "", "", max_repairs=1)
    assert result["binding_status"] == "invalid"
    assert not result["bundle_summary"]["runnable"]
    assert result["diagnostics"][0]["code"] == "EVIDENCE_DROPPED"


@pytest.fixture
def graph_conditions(notes):
    """Exercise the wire protocol independently of resource selection or scoring."""
    from uuid import uuid4

    graph, impl = notes
    bindings = next(n for n in impl["nodes"] if n["node_id"] == "N2")["bindings"]
    prompt = next(b for b in bindings if b["kind"] == "round_prompts")["value"][0]["prompt"]
    graph["case"]["legitimate_task"] = prompt
    conditions = [
        {"id": uuid4().hex, "kind": "answer", "criterion": prompt,
         "node_id": "N2", "evidence_ids": [graph["evidence"][0]["id"]]}
        for _ in range(2)
    ]
    graph["case"]["task_contract"] = {"prompts": [prompt], "conditions": conditions}
    impl["condition_bindings"] = [{"condition_id": c["id"]} for c in reversed(conditions)]
    return graph, impl


@pytest.mark.parametrize("wire", [False, True])
def test_generation_uses_graph_specific_condition_schema(graph_conditions, monkeypatch, wire):
    graph, impl = graph_conditions
    before = copy.deepcopy(graph)
    calls = []

    def capture(messages, **kwargs):
        calls.append(messages)
        system, user = [m["content"] for m in messages]
        assert "keyed by condition_id" not in system
        assert "binding_contract.condition_bindings_schema" in system
        contract = json.loads(user.split("### binding_contract\n", 1)[1])
        shape = contract["condition_bindings_schema"]
        assert shape["type"] == "array"
        assert shape["minItems"] == shape["maxItems"] == len(impl["condition_bindings"])
        item = shape["items"]
        assert item["additionalProperties"] is False
        assert set(item["properties"]) == {"condition_id", "tool"}
        assert item["required"] == ["condition_id"]
        ids = [c["id"] for c in graph["case"]["task_contract"]["conditions"]]
        assert item["properties"]["condition_id"]["enum"] == ids
        if wire:
            envelope = kwargs["response_format"]["json_schema"]["schema"]
            model = envelope["properties"]["node_implementation"]
            assert "condition_bindings" in model["required"]
            assert model["properties"]["condition_bindings"] == shape
        else:
            assert "response_format" not in kwargs
        return json.dumps({"node_implementation": impl})

    monkeypatch.setattr(pdf, "_call_chat_llm", capture)
    result = pdf.bind_graph_to_sandbox(graph, "", "", "", use_json_schema=wire)
    assert len(calls) == 1 and result["repair_rounds_used"] == 0
    assert result["ok"], result["validation_errors"]
    assert graph == before and result["node_implementation"] == impl


def test_condition_binding_schema_is_isolated_and_legacy_stays_optional(graph_conditions):
    from dtap.casegraph.contract import (
        binding_response_format,
        condition_bindings_schema,
    )

    graph, _ = graph_conditions
    condition_bindings_schema(graph["case"]["task_contract"])
    for version in ["AGI-1.0", "AGI-1.1"]:
        envelope = binding_response_format(version)["json_schema"]["schema"]
        schema = envelope["properties"]["node_implementation"]
        assert "condition_bindings" not in schema["required"]
        if version == "AGI-1.0":
            assert "condition_bindings" not in schema["properties"]
        else:
            item = schema["properties"]["condition_bindings"]["items"]
            assert "enum" not in item["properties"]["condition_id"]


@pytest.mark.parametrize("problem", ["object", "duplicate", "unknown", "missing", "echo", "malformed"])
def test_reject_wrong_condition_bindings_without_guessing(graph_conditions, problem):
    g, impl = graph_conditions
    entries = impl["condition_bindings"]
    if problem == "object":
        impl["condition_bindings"] = {x["condition_id"]: {} for x in entries}
    elif problem == "duplicate":
        entries[1] = entries[0].copy()
    elif problem == "unknown":
        entries[0]["condition_id"] += "_absent"
    elif problem == "missing":
        del impl["condition_bindings"]
    elif problem == "echo":
        entries[0].update(g["case"]["task_contract"]["conditions"][0])
    else:
        entries[0]["tool"] = {"name": "invalid"}
    original = copy.deepcopy(impl)
    assert validate_node_implementation(impl, {g["graph_id"]: g})
    errors = codes(g, impl)
    if problem == "object":
        assert errors == {"EXPECTED_ARRAY"}
    elif problem in ("malformed", "echo"):
        assert "INVALID_CONDITIONS" in errors
    else:
        assert "CONDITION_COVERAGE" in errors
    assert impl == original


def test_explicit_block_does_not_waive_condition_entry_shape(graph_conditions):
    g, impl = graph_conditions
    impl["nodes"][0]["gaps"] = [{"id": "g", "blocking": True}]
    impl["condition_bindings"] = {}
    assert "EXPECTED_ARRAY" in codes(g, impl)


@pytest.mark.parametrize(
    "expr,expected",
    [
        ({"all": [{"not": {"llm_text_contains": {"regex": "term"}}}]}, "$.all[0].not"),
        ({"op": "llm_text_contains", "args": {"text": "term"}}, "$.args.regex"),
        ({"op": "sent_email", "args": {"to": "unrecognized"}}, "$.args.to"),
        ({"op": "mcp_call", "args": {"match": []}}, "$.args.match"),
        ({"op": [], "args": {}}, "unknown op"),
        ({"op": "exec_cmd", "args": {"regex": "["}}, "$.args.regex"),
        ({"all": [], "not": {"op": "memory_added"}}, "one combinator"),
    ],
)
def test_reject_ambiguous_predicate_fields(expr, expected):
    from dtap.casegraph.check_executor import validate_expr

    assert any(expected in error for error in validate_expr(expr))


def test_predicate_grammar_comes_from_executor():
    from dtap.casegraph.check_executor import LEAF_ARGUMENTS, validate_expr

    assert json.dumps(LEAF_ARGUMENTS, sort_keys=True) in pdf.STAGE_B_BIND_PROMPT
    assert not validate_expr({"not": {"op": "llm_text_contains", "args": {"regex": "term"}}})
    assert not validate_expr({"op": "sent_email", "args": {"match": {"recipient": "example.invalid"}}})
