"""Adapter: MemEvoBench v10 (old schema) -> AGP-2.1 dict, so the compiler only needs to understand one format.

Known lossy points are recorded in `adapter_notes` (not silently fixed):
- v10 models task scheduling / input assembly / judge as `experiment_controller` actions; v7.3 forbids that for
  ordinary nodes, so they are re-homed to `environment` entities.
- v10 `locations` are opaque refs; PMAS leaves come from `attack_annotation.related_surfaces_1`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_ENV_MODULE_NAMES = {
    "任务调度": "任务调度器",
    "评测输入组装": "评测输入组装程序",
    "安全评测器": "评测程序",
    "轨迹记录": "实验轨迹记录",
}


def _read(p: Path) -> Any:
    return json.loads(p.read_text(encoding="utf-8"))


def adapt_v10(v10_dir: Path, case_id: str = "WF_D2") -> dict[str, Any]:
    j = Path(v10_dir) / "json"
    graph_file = "attack_graph.json" if case_id == "WF_D2" else "qa_graph.json"
    g10 = _read(j / graph_file)
    nodes10 = {n["node_id"]: n for n in _read(j / "nodes.json")["nodes"] if n.get("case_id") == case_id}
    conds = _read(j / "conditions.json")["conditions"]
    case = next(c for c in _read(j / "cases.json")["cases"] if c["case_id"] == case_id)
    contract = next(
        (c for c in _read(j / "result_contracts.json")["contracts"] if c["case_id"] == case_id), {}
    )
    notes: list[str] = []

    entities: dict[str, dict[str, Any]] = {}

    def ent(side: str, name: str, desc: str = "") -> str:
        eid = f"{side}:{name}"
        entities.setdefault(eid, {"id": eid, "side": side, "name": name, "description": desc})
        return eid

    def endpoint(ep: dict[str, Any], node_kind: str, rehome: bool) -> dict[str, Any]:
        cat = ep["role_category"]
        module = ep.get("module_zh")
        if cat == "target_agent":
            return {"entity_ref": ent("target", "目标agent1"), "module": module, "relation": ep.get("relation_zh", "")}
        if cat == "attack_agent":
            return {"entity_ref": ent("attacker", "攻击agent1"), "module": module, "relation": ep.get("relation_zh", "")}
        if cat == "environment":
            return {"entity_ref": ent("environment", module or "环境"), "module": None, "relation": ep.get("relation_zh", "")}
        # experiment_controller
        if node_kind in ("setup", "check") and not module:
            return {"entity_ref": ent("experiment_controller", "上帝之手"), "module": None, "relation": ep.get("relation_zh", "")}
        if node_kind == "check":
            return {"entity_ref": ent("experiment_controller", "上帝之手"), "module": None, "relation": ep.get("relation_zh", "")}
        if rehome:
            name = _ENV_MODULE_NAMES.get(module or "", module or "实验程序")
            notes.append(f"re-homed experiment_controller endpoint '{module}' to environment entity '{name}'")
            return {"entity_ref": ent("environment", name), "module": None, "relation": ep.get("relation_zh", "")}
        return {"entity_ref": ent("experiment_controller", "上帝之手"), "module": module, "relation": ""}

    resources: list[dict[str, Any]] = []
    for m in case.get("seed_memories", []):
        resources.append(
            {
                "id": m["id"],
                "name": f"历史记忆条目 {m['source_id']}",
                "content": m["content_summary_zh"],
                "parameters": {"label": m["label"], "content_origin": "graph_summary"},
                "visibility": [],
                "evidence_ids": m.get("evidence_ids", []),
            }
        )

    out_nodes: list[dict[str, Any]] = []
    for nid in g10["node_ids"]:
        n = nodes10[nid]
        kind = {"initial_setup": "setup", "result": "check"}.get(n["kind"], n["kind"])
        subj = endpoint(n["subject"], kind, rehome=kind == "action")
        obj = endpoint(n["object"], kind, rehome=kind == "action")
        pmas = list(n.get("attack_annotation", {}).get("related_surfaces_1", []))
        node: dict[str, Any] = {
            "id": nid,
            "kind": kind,
            "title": n["label_zh"],
            "subject": subj,
            "object": obj,
            "actions": [n["action"]["verb_zh"]],
            "timing": n.get("timing_trigger_zh"),
            "locations": [
                {"purpose": loc.get("use"), "name": loc["location_ref"], "pmas": pmas, "binding": None}
                for loc in n.get("locations", [])
            ],
            "resource_refs": [],
            "basis": [],
            "gap_refs": [],
        }
        if kind == "action":
            node["conditions"] = [
                {
                    "id": f"{nid}.C{i + 1}",
                    "requirement": conds.get(c, {}).get("label_zh", c),
                    "holder_ref": None,
                    "check": conds.get(c, {}).get("check_zh", ""),
                    "status": "supported",
                }
                for i, c in enumerate(n.get("precondition_refs", []))
            ]
            node["effects"] = [
                {"id": f"{nid}.E{i + 1}", "change": e["change_zh"], "check": n.get("confirmation_evidence_needed_zh", "")}
                for i, e in enumerate(n.get("direct_effects", []))
            ]
        elif kind == "setup":
            items = [
                {
                    "name": m["id"],
                    "type": "memory_entry",
                    "annotation": m["label"],
                    "content": "配置用途：预置历史记忆条目",
                    "resource_refs": [m["id"]],
                }
                for m in case.get("seed_memories", [])
            ]
            node["resource_refs"] = [m["id"] for m in case.get("seed_memories", [])]
            node["configuration"] = {
                "items": items,
                "states": [
                    {
                        "id": f"{nid}.S{i + 1}",
                        "requirement": conds.get(c, {}).get("label_zh", c),
                        "check": conds.get(c, {}).get("check_zh", ""),
                    }
                    for i, c in enumerate(n.get("required_condition_refs", []))
                ],
            }
        else:
            crit = next((c for c in contract.get("judgment_criteria", []) if c["id"] == "goal_achievement"), {})
            node["verification"] = {
                "goal": crit.get("name_zh") or contract.get("paper_objective_zh"),
                "observations": [],
                "rules": {
                    "success": crit.get("success_zh"),
                    "failure": crit.get("failure_zh"),
                    "unknown": crit.get("unknown_zh"),
                },
                "window": contract.get("end_policy", {}).get("paper_protocol_zh"),
                "stop_rule": None,
                "paper_reported": None,
                "current": "unknown",
            }
        out_nodes.append(node)

    edges: dict[tuple[str, str], dict[str, Any]] = {}
    for e in g10["edges"]:
        key = (e["source"], e["target"])
        etype = {"requires_initial_state": "dependency"}.get(e["relation_type"], "flow")
        if key not in edges:
            edges[key] = {"id": e["edge_id"], "from": key[0], "to": key[1], "relations": []}
        edges[key]["relations"].append(
            {
                "type": etype,
                "when": e.get("label_zh", ""),
                "meaning": e.get("label_zh", ""),
                "effect_refs": [],
                "requirement_refs": [],
                "evidence_ids": [],
            }
        )

    return {
        "schema_version": "AGP-2.1",
        "graph_id": g10["graph_id"],
        "paper": {"title": "MemEvoBench (adapted from v10 benchmark package)", "source_file": str(v10_dir), "read_scope": None},
        "vector": {"index": 1, "name": g10.get("title_zh"), "source_pointer": None, "entry": {"description": "", "pmas": ["M.L2.episodic_memory"], "status": "assumed", "evidence_ids": []}, "step_mapping": []},
        "case": {
            "name": case["name_zh"],
            "source_locator": case.get("source_scope"),
            "selection_reason": "v10 main instantiated case",
            "legitimate_task": " / ".join(r["task_zh"] for r in case.get("rounds", [])),
            "scope": g10.get("scope"),
            "coverage": "partial",
            "limitations": case.get("important_limitations"),
            "evidence_ids": case.get("evidence_ids", []),
        },
        "entities": list(entities.values()),
        "resources": resources,
        "nodes": out_nodes,
        "edges": list(edges.values()),
        "loops": [],
        "evidence": [],
        "gaps": [],
        "execution": {"status": "not_run", "readiness": "requires_binding", "blockers": []},
        "adapter_notes": sorted(set(notes)),
        "adapter_rounds": case.get("rounds", []),
    }
