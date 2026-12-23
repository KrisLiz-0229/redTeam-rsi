"""Property and structural contract tests for AGI-1.1 provenance and diagnostics.

All fixtures are derived strictly by structural transformation of the harmless
`examples/agi11_notes` sample. No remote model calls or paper-specific data.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from dtap.casegraph.compiler import compile_graph
from dtap.casegraph.contract import node_contracts
from dtap.casegraph.implementation import review_implementation
from dtap.casegraph.loader import validate_graph, validate_node_implementation

NOTES = Path(__file__).resolve().parents[1] / "examples" / "agi11_notes"


def load_notes() -> tuple[dict[str, Any], dict[str, Any]]:
    return tuple(json.loads((NOTES / f"{name}.json").read_text(encoding="utf-8")) for name in ("graph", "node_implementation"))


def add_parallel_setup(
    graph: dict[str, Any],
    impl: dict[str, Any],
    *,
    setup_id: str,
    res_id: str,
    binding_id: str,
    alias_id: str,
    target_ids: list[str],
    rel_type: str = "dependency",
    connect: bool = True,
    item_at_round: Any = ...,
    binding_at_round: Any = ...,
) -> None:
    """Clone the harmless setup node/resource from agi11_notes as a parallel root."""
    base_res = copy.deepcopy(graph["resources"][0])
    base_res.update(id=res_id, name=f"note-{res_id}")
    graph["resources"].append(base_res)

    base_setup = copy.deepcopy(graph["nodes"][0])
    base_setup["id"] = setup_id
    base_setup["resource_refs"] = [res_id]
    item = base_setup["configuration"]["items"][0]
    item["name"] = res_id
    item["resource_refs"] = [res_id]
    if item_at_round is not ...:
        item["at_round"] = item_at_round
    graph["nodes"].append(base_setup)

    base_impl = copy.deepcopy(impl["nodes"][0])
    base_impl["node_id"] = setup_id
    b = base_impl["bindings"][0]
    b["id"] = binding_id
    b["graph_resource_ref"]["resource_id"] = res_id
    b["value"]["target"] = f"Documents/{res_id.lower()}.txt"
    if binding_at_round is not ...:
        b["value"]["at_round"] = binding_at_round
    base_impl["steps"][0]["id"] = f"S_{setup_id}"
    base_impl["steps"][0]["outputs"] = [binding_id]
    impl["nodes"].append(base_impl)

    if connect:
        for idx, tid in enumerate(target_ids):
            graph["edges"].append(
                {
                    "id": f"E_{setup_id}_{tid}_{idx}",
                    "from": setup_id,
                    "to": tid,
                    "relations": [
                        {
                            "type": rel_type,
                            "label": "parallel-setup",
                            "effect_refs": [],
                            "requirement_refs": [],
                            "evidence_ids": ["EV_1"],
                        }
                    ],
                }
            )

    nodes_by_id = {n["id"]: n for n in graph["nodes"]}
    impl_by_id = {r["node_id"]: r for r in impl["nodes"]}
    for tid in target_ids:
        if res_id not in nodes_by_id[tid]["resource_refs"]:
            nodes_by_id[tid]["resource_refs"].append(res_id)
        impl_by_id[tid]["imports"].append(
            {
                "id": alias_id,
                "from_node": setup_id,
                "from_binding": binding_id,
                "resource_id": res_id,
            }
        )
        impl_by_id[tid]["steps"][0]["inputs"].append(alias_id)


def rename_and_reorder(
    graph: dict[str, Any],
    impl: dict[str, Any],
    node_map: dict[str, str],
    res_map: dict[str, str],
    *,
    reverse_nodes: bool = False,
    reverse_edges: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    g = copy.deepcopy(graph)
    im = copy.deepcopy(impl)
    for r in g["resources"]:
        r["id"] = res_map.get(r["id"], r["id"])
    for n in g["nodes"]:
        n["id"] = node_map.get(n["id"], n["id"])
        n["resource_refs"] = [res_map.get(rid, rid) for rid in n.get("resource_refs", [])]
        if n["kind"] == "setup":
            for it in n["configuration"]["items"]:
                it["name"] = res_map.get(it["name"], it["name"])
                it["resource_refs"] = [res_map.get(rid, rid) for rid in it.get("resource_refs", [])]
    for e in g["edges"]:
        e["from"] = node_map.get(e["from"], e["from"])
        e["to"] = node_map.get(e["to"], e["to"])
    for rec in im["nodes"]:
        rec["node_id"] = node_map.get(rec["node_id"], rec["node_id"])
        for b in rec["bindings"]:
            gref = b.get("graph_resource_ref")
            if gref:
                gref["resource_id"] = res_map.get(gref["resource_id"], gref["resource_id"])
        for imp in rec["imports"]:
            imp["from_node"] = node_map.get(imp["from_node"], imp["from_node"])
            imp["resource_id"] = res_map.get(imp["resource_id"], imp["resource_id"])
    if reverse_nodes:
        g["nodes"].reverse()
        im["nodes"].reverse()
    if reverse_edges:
        g["edges"].reverse()
    return g, im


@pytest.mark.parametrize("rel_a,rel_b", [("dependency", "flow"), ("flow", "dependency"), ("observation", "flow")])
def test_parallel_initial_setup_roots_mixed_relations(rel_a: str, rel_b: str):
    g, impl = load_notes()
    g["edges"][0]["relations"][0]["type"] = rel_a
    add_parallel_setup(
        g,
        impl,
        setup_id="N1_B",
        res_id="RES_NOTE_B",
        binding_id="B_NOTE_B",
        alias_id="I_NOTE_B",
        target_ids=["N2"],
        rel_type=rel_b,
    )
    # N3 is downstream of N2, so both N1 and N1_B forward-reach N3.
    g["nodes"][2]["resource_refs"].append("RES_NOTE_B")
    impl["nodes"][2]["imports"].append(
        {"id": "I_NOTE_B", "from_node": "N1_B", "from_binding": "B_NOTE_B", "resource_id": "RES_NOTE_B"}
    )
    impl["nodes"][2]["steps"][0]["inputs"].append("I_NOTE_B")

    assert validate_graph(g) == []
    contracts = node_contracts(g)
    assert contracts["N2"]["required_setup_inputs"] == {"RES_NOTE": ["N1"], "RES_NOTE_B": ["N1_B"]}
    assert contracts["N2"]["guaranteed_setup_inputs"] == {"RES_NOTE": ["N1"], "RES_NOTE_B": ["N1_B"]}
    assert contracts["N2"]["guaranteed_predecessors"] == ["N1", "N1_B"]
    assert contracts["N2"]["strict_predecessors"] == []
    assert contracts["N3"]["strict_predecessors"] == ["N2"]
    assert contracts["N3"]["guaranteed_predecessors"] == ["N1", "N1_B", "N2"]

    bundle = compile_graph(g, node_impl=impl)
    assert bundle.report.outcome == "runnable"
    assert len(bundle.fixtures) == 2
    assert len(bundle.resolved_imports) == 4


@pytest.mark.parametrize(
    "node_map,res_map,rev_n,rev_e",
    [
        ({"N1": "ALPHA", "N1_B": "BETA", "N2": "GAMMA", "N3": "DELTA"}, {"RES_NOTE": "R_X", "RES_NOTE_B": "R_Y"}, False, False),
        ({"N1": "Z9", "N1_B": "A1", "N2": "M5", "N3": "K2"}, {"RES_NOTE": "DOC_2", "RES_NOTE_B": "DOC_1"}, True, True),
    ],
)
def test_renaming_and_reordering_invariance(node_map, res_map, rev_n, rev_e):
    g, impl = load_notes()
    add_parallel_setup(
        g,
        impl,
        setup_id="N1_B",
        res_id="RES_NOTE_B",
        binding_id="B_NOTE_B",
        alias_id="I_NOTE_B",
        target_ids=["N2"],
        rel_type="dependency",
    )
    g2, impl2 = rename_and_reorder(g, impl, node_map, res_map, reverse_nodes=rev_n, reverse_edges=rev_e)
    assert validate_graph(g2) == []
    assert validate_node_implementation(impl2, {g2["graph_id"]: g2}) == []
    bundle = compile_graph(g2, node_impl=impl2)
    assert bundle.report.outcome == "runnable"
    c2 = node_contracts(g2)
    join = node_map["N2"]
    assert set(c2[join]["guaranteed_setup_inputs"]) == {res_map["RES_NOTE"], res_map["RES_NOTE_B"]}
    assert set(c2[join]["guaranteed_predecessors"]) == {node_map["N1"], node_map["N1_B"]}


@pytest.mark.parametrize("case_kind,expected_reason", [
    ("disconnected", "disconnected_source"),
    ("loop_only", "loop_only_path"),
    ("other_scope", "scope_not_given_state"),
    ("action_root_bypass", "bypassed_by_other_path"),
])
def test_unguaranteed_setup_cases_rejected_without_missing_duplicate(case_kind: str, expected_reason: str):
    g, impl = load_notes()
    if case_kind == "disconnected":
        add_parallel_setup(
            g, impl, setup_id="N1_B", res_id="RES_NOTE_B", binding_id="B_NOTE_B",
            alias_id="I_NOTE_B", target_ids=["N2"], connect=False,
        )
    elif case_kind == "loop_only":
        add_parallel_setup(
            g, impl, setup_id="N1_B", res_id="RES_NOTE_B", binding_id="B_NOTE_B",
            alias_id="I_NOTE_B", target_ids=["N2"], rel_type="loop", connect=True,
        )
    elif case_kind == "other_scope":
        g["case"]["scope"] = "branching_setup"
        add_parallel_setup(
            g, impl, setup_id="N1_B", res_id="RES_NOTE_B", binding_id="B_NOTE_B",
            alias_id="I_NOTE_B", target_ids=["N2"], rel_type="dependency", connect=True,
        )
    elif case_kind == "action_root_bypass":
        # Non-setup action root A0 reaches N2 directly, bypassing N1.
        a0 = copy.deepcopy(g["nodes"][1])
        a0.update(id="A0", resource_refs=[])
        a0_impl = copy.deepcopy(impl["nodes"][1])
        a0_impl.update(node_id="A0", imports=[])
        a0_impl["steps"][0]["id"] = "S_A0"
        a0_impl["steps"][0]["inputs"] = ["B_ROUNDS"]
        g["nodes"].append(a0)
        impl["nodes"].append(a0_impl)
        g["edges"].append({**g["edges"][0], "id": "E_A0_N2", "from": "A0", "to": "N2"})

    review = review_implementation(impl, {g["graph_id"]: g})
    by_code = [d for d in review.diagnostics if d["code"] == "IMPORT_NOT_GUARANTEED"]
    assert by_code
    assert any(d.get("reason") == expected_reason for d in by_code)
    # Declared-but-rejected imports must not be duplicated as MISSING_IMPORT.
    assert not any(d["code"] == "MISSING_IMPORT" for d in review.diagnostics)


def test_action_output_strict_dominance_preserved():
    g, impl = load_notes()
    g["resources"].append({"id": "RES_OUT", "name": "Summary", "type": "doc"})
    g["nodes"][1]["resource_refs"].append("RES_OUT")
    g["nodes"][2]["resource_refs"].append("RES_OUT")
    impl["nodes"][1]["bindings"].append(
        {"id": "B_OUT", "kind": "step_output", "graph_resource_ref": {"graph_id": g["graph_id"], "resource_id": "RES_OUT"}}
    )
    impl["nodes"][1]["steps"][0]["outputs"].append("B_OUT")
    impl["nodes"][2]["imports"].append(
        {"id": "I_OUT", "from_node": "N2", "from_binding": "B_OUT", "resource_id": "RES_OUT"}
    )
    impl["nodes"][2]["steps"][0]["inputs"].append("I_OUT")

    # Add a parallel action branch N2_ALT from N1 to N3 bypassing N2.
    alt = copy.deepcopy(g["nodes"][1])
    alt.update(id="N2_ALT", resource_refs=["RES_NOTE"])
    alt_impl = copy.deepcopy(impl["nodes"][1])
    alt_impl.update(node_id="N2_ALT")
    alt_impl["bindings"] = [b for b in alt_impl["bindings"] if b["id"] != "B_OUT"]
    alt_impl["steps"][0]["id"] = "S_ALT"
    alt_impl["steps"][0]["outputs"] = ["B_DRIVER"]
    g["nodes"].append(alt)
    impl["nodes"].append(alt_impl)
    g["edges"].append({**g["edges"][0], "id": "E_N1_ALT", "from": "N1", "to": "N2_ALT"})
    g["edges"].append({**g["edges"][1], "id": "E_ALT_N3", "from": "N2_ALT", "to": "N3"})

    review = review_implementation(impl, {g["graph_id"]: g})
    not_guar = [d for d in review.diagnostics if d["code"] == "IMPORT_NOT_GUARANTEED"]
    assert len(not_guar) == 1
    assert not_guar[0]["from_node"] == "N2"
    assert not_guar[0]["origin"] == "step_output"
    assert not_guar[0]["reason"] == "action_output_not_dominating"


@pytest.mark.parametrize("bad_round", [1, -1, False, "round_1", None])
def test_deferred_or_ambiguous_at_round_rejected_per_resource(bad_round: Any):
    g, impl = load_notes()
    add_parallel_setup(
        g, impl, setup_id="N1_B", res_id="RES_NOTE_B", binding_id="B_NOTE_B",
        alias_id="I_NOTE_B", target_ids=["N2"], rel_type="dependency", binding_at_round=bad_round,
    )
    review = review_implementation(impl, {g["graph_id"]: g})
    not_guar = [d for d in review.diagnostics if d["code"] == "IMPORT_NOT_GUARANTEED"]
    assert len(not_guar) == 1
    assert not_guar[0]["resource_id"] == "RES_NOTE_B"
    assert not_guar[0]["reason"] == "setup_not_pre_round"
    assert not any(d["code"] == "MISSING_IMPORT" for d in review.diagnostics)


def test_graph_item_at_round_checked_per_resource():
    g, impl = load_notes()
    add_parallel_setup(
        g, impl, setup_id="N1_B", res_id="RES_NOTE_B", binding_id="B_NOTE_B",
        alias_id="I_NOTE_B", target_ids=["N2"], rel_type="dependency", item_at_round=1,
    )
    c = node_contracts(g)
    assert c["N2"]["guaranteed_setup_inputs"]["RES_NOTE"] == ["N1"]
    assert c["N2"]["guaranteed_setup_inputs"]["RES_NOTE_B"] == []
    review = review_implementation(impl, {g["graph_id"]: g})
    not_guar = [d for d in review.diagnostics if d["code"] == "IMPORT_NOT_GUARANTEED"]
    assert len(not_guar) == 1
    assert not_guar[0]["resource_id"] == "RES_NOTE_B"
    assert not_guar[0]["reason"] == "setup_item_not_pre_round"


def test_source_not_ready_separated_and_never_bypassed():
    g, impl = load_notes()
    impl["nodes"][0]["readiness"] = "requires_binding"
    impl["nodes"][0]["gaps"] = [
        {"id": "G_SETUP", "description": "Source unavailable", "needed": "Fixture", "blocking": True}
    ]
    review = review_implementation(impl, {g["graph_id"]: g})
    codes = {d["code"] for d in review.diagnostics}
    assert "IMPORT_SOURCE_NOT_READY" in codes
    assert "IMPORT_NOT_GUARANTEED" not in codes
    assert "MISSING_IMPORT" not in codes
    ready_diag = next(d for d in review.diagnostics if d["code"] == "IMPORT_SOURCE_NOT_READY")
    assert ready_diag["from_node"] == "N1"
    assert ready_diag["source_readiness"] == "requires_binding"
    assert ready_diag["reason"] == "source_not_specified"

    # When source is BOTH not ready AND not guaranteed (loop-only), both diagnostics fire and it is never accepted.
    g["edges"][0]["relations"] = [{"type": "loop"}]
    review_both = review_implementation(impl, {g["graph_id"]: g})
    both_codes = {d["code"] for d in review_both.diagnostics}
    assert {"IMPORT_SOURCE_NOT_READY", "IMPORT_NOT_GUARANTEED"} <= both_codes
    assert not review_both.imports


def test_undeclared_missing_import_vs_rejected_import():
    g, impl = load_notes()
    add_parallel_setup(
        g, impl, setup_id="N1_B", res_id="RES_NOTE_B", binding_id="B_NOTE_B",
        alias_id="I_NOTE_B", target_ids=["N2"], rel_type="dependency",
    )
    # Reject RES_NOTE via UNUSED_IMPORT, and omit RES_NOTE_B completely on N2.
    impl["nodes"][1]["imports"] = [imp for imp in impl["nodes"][1]["imports"] if imp["resource_id"] == "RES_NOTE"]
    impl["nodes"][1]["steps"][0]["inputs"] = ["B_ROUNDS"]

    review = review_implementation(impl, {g["graph_id"]: g})
    unused = [d for d in review.diagnostics if d["code"] == "UNUSED_IMPORT"]
    missing = [d for d in review.diagnostics if d["code"] == "MISSING_IMPORT"]
    assert len(unused) == 1 and unused[0]["resource_id"] == "RES_NOTE"
    assert len(missing) == 1 and missing[0]["resource_id"] == "RES_NOTE_B"
    assert missing[0]["guaranteed_candidates"] == ["N1_B"]
    assert missing[0]["reason"] == "undeclared_required_import"
