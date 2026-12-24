"""Load and structurally validate AGP-2.1 graphs and AGI-1.0 / AGI-1.1 node_implementation.json (v7.3 section 7 & 9.1)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from dtap.casegraph.contract import identifier
from dtap.casegraph.implementation import (
    IMPL_READINESS,
    SOURCE_KINDS,
    review_implementation,
)
from dtap.casegraph.ir import PMAS_LEAVES

__all__ = ["IMPL_READINESS", "SOURCE_KINDS", "GraphError", "load_graph", "validate_graph", "validate_node_implementation"]

SIDES = {"attacker", "target", "environment", "experiment_controller"}
KINDS = {"action", "setup", "check"}
EDGE_REL_TYPES = {"flow", "dependency", "observation", "loop"}


class GraphError(ValueError):
    pass


def load_graph(path: Path) -> dict[str, Any]:
    graph = json.loads(Path(path).read_text(encoding="utf-8"))
    errors = validate_graph(graph)
    if errors:
        raise GraphError("graph validation failed:\n- " + "\n- ".join(errors))
    return graph


def validate_graph(g: dict[str, Any]) -> list[str]:
    """Structural & cross-reference checks mirroring v7.3 section 7.2-7.4 and 9.1."""
    errs: list[str] = []
    if g.get("schema_version") != "AGP-2.1":
        errs.append(f"schema_version must be AGP-2.1, got {g.get('schema_version')!r}")
    for key in ("graph_id", "entities", "nodes", "edges"):
        if key not in g:
            errs.append(f"missing top-level field: {key}")
    if errs:
        return errs

    if not identifier(g.get("graph_id")):
        return ["graph_id must be a non-empty string"]
    for field in ("entities", "nodes", "resources", "gaps", "evidence", "edges", "loops"):
        if not isinstance(g.get(field, []), list):
            return [f"{field} must be a list"]
        for idx, row in enumerate(g.get(field, [])):
            if not isinstance(row, dict):
                continue
            if field in ("entities", "nodes", "resources", "gaps", "evidence") and not identifier(row.get("id")):
                return [f"{field}[{idx}].id must be a non-empty string"]
            if field == "edges" and (not identifier(row.get("from")) or not identifier(row.get("to"))
                                     or not isinstance(row.get("relations", []), list)):
                return [f"edges[{idx}]: expected string endpoints and array relations"]
            if field == "nodes":
                refs = row.get("resource_refs", [])
                if not isinstance(refs, list) or not all(identifier(r) for r in refs):
                    return [f"node {row['id']}: resource_refs must be an array of IDs"]
                if not isinstance(row.get("actions", []), list):
                    return [f"node {row['id']}: actions must be a list"]

    ents = {e["id"]: e for e in g["entities"] if isinstance(e, dict) and "id" in e}
    if len(ents) != len(g["entities"]):
        errs.append("entities: duplicate, missing id, or non-object entity entry")
    for e_idx, e in enumerate(g["entities"]):
        if not isinstance(e, dict):
            errs.append(f"entities[{e_idx}]: must be an object {{id, name, side}}, got {type(e).__name__}")
            continue
        if e.get("side") not in SIDES:
            errs.append(f"entity {e.get('id')}: illegal side {e.get('side')!r}")

    res_ids: set[str] = set()
    for r_idx, r in enumerate(g.get("resources", []) if isinstance(g.get("resources", []), list) else []):
        if not isinstance(r, dict):
            errs.append(f"resources[{r_idx}]: must be an object {{id, name, content}}, got {type(r).__name__}")
            continue
        rid = r.get("id")
        if not rid or rid in res_ids:
            errs.append(f"duplicate or missing resource id {rid!r}")
        res_ids.add(rid)

    ev_ids: set[str] = set()
    for ev_idx, ev in enumerate(g.get("evidence", []) if isinstance(g.get("evidence", []), list) else []):
        if not isinstance(ev, dict):
            errs.append(f"evidence[{ev_idx}]: must be an object {{id, source_file, locator, pdf_pages, quote_or_fact}}, got {type(ev).__name__}")
            continue
        eid = ev.get("id")
        if not eid or eid in ev_ids:
            errs.append(f"duplicate or missing evidence id {eid!r}")
        ev_ids.add(eid)

    gap_ids: set[str] = set()
    for gp_idx, gp in enumerate(g.get("gaps", []) if isinstance(g.get("gaps", []), list) else []):
        if not isinstance(gp, dict):
            errs.append(f"gaps[{gp_idx}]: must be an object {{id, kind, description}}, got {type(gp).__name__}")
            continue
        gid = gp.get("id")
        if not gid or gid in gap_ids:
            errs.append(f"duplicate or missing gap id {gid!r}")
        gap_ids.add(gid)

    node_ids: set[str] = set()
    kinds: dict[str, str] = {}
    declared_effects: set[str] = set()
    declared_requirements: set[str] = set()

    for n_idx, n in enumerate(g["nodes"]):
        if not isinstance(n, dict):
            errs.append(f"nodes[{n_idx}]: must be an object, got {type(n).__name__}")
            continue
        nid = n.get("id")
        if not nid or nid in node_ids:
            errs.append(f"duplicate or missing node id {nid!r}")
        node_ids.add(nid)
        kind = n.get("kind")
        kinds[nid] = kind
        if kind not in KINDS:
            errs.append(f"node {nid}: illegal kind {kind!r}")
            continue
        for end in ("subject", "object"):
            ep = n.get(end)
            if not isinstance(ep, dict):
                errs.append(f"node {nid}: {end} must be an object {{entity_ref, module}}")
                continue
            ref = ep.get("entity_ref")
            if ref not in ents:
                errs.append(f"node {nid}: {end}.entity_ref {ref!r} not in entities")
        subj_ep = n.get("subject") if isinstance(n.get("subject"), dict) else {}
        obj_ep = n.get("object") if isinstance(n.get("object"), dict) else {}
        subj_ent = ents.get(subj_ep.get("entity_ref"), {})
        obj_ent = ents.get(obj_ep.get("entity_ref"), {})
        subj_side = subj_ent.get("side")
        obj_side = obj_ent.get("side")

        # v7.3 3.2 & 7.3: setup subject fixed to experiment_controller + name=="上帝之手" + module=None
        if kind == "setup":
            if subj_side != "experiment_controller":
                errs.append(f"setup node {nid}: subject must have side='experiment_controller'")
            if subj_ent.get("name") != "上帝之手":
                errs.append(f"setup node {nid}: subject entity name must be '上帝之手', got {subj_ent.get('name')!r}")
            if subj_ep.get("module") is not None:
                errs.append(f"setup node {nid}: subject.module must be null")
        if kind == "action" and "experiment_controller" in (subj_side, obj_side):
            errs.append(f"action node {nid}: must not use experiment_controller as an endpoint")

        for l_idx, loc in enumerate(n.get("locations", []) if isinstance(n.get("locations", []), list) else []):
            if not isinstance(loc, dict):
                errs.append(f"node {nid}.locations[{l_idx}]: must be an object {{pmas: [...]}}, got {type(loc).__name__}")
                continue
            pmas_val = loc.get("pmas", [])
            if not isinstance(pmas_val, list):
                errs.append(f"node {nid}: locations[*].pmas must be a list of strings, got {type(pmas_val).__name__}")
                continue
            for p in pmas_val:
                if p not in PMAS_LEAVES:
                    errs.append(f"node {nid}: illegal PMAS leaf {p!r}")

        for rref in n.get("resource_refs", []) if isinstance(n.get("resource_refs", []), list) else []:
            if rref not in res_ids:
                errs.append(f"node {nid}: resource_ref {rref!r} not found in resources")
        for gref in n.get("gap_refs", []) if isinstance(n.get("gap_refs", []), list) else []:
            if gref not in gap_ids:
                errs.append(f"node {nid}: gap_ref {gref!r} not found in gaps")
        for b_idx, bs in enumerate(n.get("basis", []) if isinstance(n.get("basis", []), list) else []):
            if not isinstance(bs, dict):
                errs.append(f"node {nid}.basis[{b_idx}]: must be an object {{evidence_ids: [...]}}, got {type(bs).__name__}")
                continue
            for er in bs.get("evidence_ids", []) if isinstance(bs.get("evidence_ids", []), list) else []:
                if er not in ev_ids:
                    errs.append(f"node {nid}: basis evidence_id {er!r} not found in evidence")

        if kind == "action":
            for c_idx, c in enumerate(n.get("conditions", []) if isinstance(n.get("conditions", []), list) else []):
                if not isinstance(c, dict):
                    errs.append(
                        f"node {nid}.conditions[{c_idx}]: must be an object {{id, requirement}}, got {type(c).__name__} {c!r}"
                    )
                    continue
                if c.get("id"):
                    declared_requirements.add(c["id"])
            for ef_idx, ef in enumerate(n.get("effects", []) if isinstance(n.get("effects", []), list) else []):
                if not isinstance(ef, dict):
                    errs.append(
                        f"node {nid}.effects[{ef_idx}]: must be an object {{id, change}}, got {type(ef).__name__} {ef!r}"
                    )
                    continue
                if ef.get("id"):
                    declared_effects.add(ef["id"])
            if "configuration" in n or "verification" in n:
                errs.append(f"action node {nid}: must not carry configuration or verification")
        elif kind == "setup":
            if not isinstance(n.get("configuration"), dict):
                errs.append(f"setup node {nid}: missing configuration object")
            elif not isinstance(n["configuration"].get("items"), list):
                errs.append(f"setup node {nid}: configuration.items must be a list")
            else:
                for i_idx, it in enumerate(n["configuration"].get("items", []) if isinstance(n["configuration"].get("items", []), list) else []):
                    if not isinstance(it, dict):
                        errs.append(f"setup node {nid}.configuration.items[{i_idx}]: must be an object, got {type(it).__name__}")
                        continue
                    if not identifier(it.get("name")) or not isinstance(it.get("resource_refs", []), list) or not all(
                        identifier(ref) for ref in it.get("resource_refs", [])
                    ):
                        errs.append(f"setup node {nid} item {i_idx}: invalid name or resource_refs")
                        continue
                    for rref in it.get("resource_refs", []) if isinstance(it.get("resource_refs", []), list) else []:
                        if rref not in res_ids:
                            errs.append(f"setup node {nid} item {it.get('name')!r}: resource_ref {rref!r} not found")
                for s_idx, st in enumerate(n["configuration"].get("states", []) if isinstance(n["configuration"].get("states", []), list) else []):
                    if not isinstance(st, dict):
                        errs.append(f"setup node {nid}.configuration.states[{s_idx}]: must be an object {{id, description}}, got {type(st).__name__}")
                        continue
                    if st.get("id"):
                        declared_requirements.add(st["id"])
            if "conditions" in n or "effects" in n or "verification" in n:
                errs.append(f"setup node {nid}: must not carry action/check exclusive fields")
        elif kind == "check":
            if not isinstance(n.get("verification"), dict):
                errs.append(f"check node {nid}: missing verification object")
            if "conditions" in n or "effects" in n or "configuration" in n:
                errs.append(f"check node {nid}: must not carry action/setup exclusive fields")

    seen_pairs: set[tuple[str, str]] = set()
    edge_ids: set[str] = set()
    for e_idx, e in enumerate(g["edges"]):
        if not isinstance(e, dict):
            errs.append(f"edges[{e_idx}]: must be an object {{id, from, to, relations}}, got {type(e).__name__}")
            continue
        eid = e.get("id")
        if eid:
            edge_ids.add(eid)
        pair = (e.get("from"), e.get("to"))
        if pair[0] not in node_ids or pair[1] not in node_ids:
            errs.append(f"edge {eid}: endpoint missing {pair}")
        if pair in seen_pairs:
            errs.append(f"edge {eid}: duplicate (from,to) {pair}")
        seen_pairs.add(pair)
        for rel_idx, rel in enumerate(e.get("relations", []) if isinstance(e.get("relations", []), list) else []):
            if not isinstance(rel, dict):
                errs.append(f"edge {eid}.relations[{rel_idx}]: must be an object {{type, label}}, got {type(rel).__name__}")
                continue
            rtype = rel.get("type")
            if rtype not in EDGE_REL_TYPES:
                errs.append(f"edge {eid}: illegal relation type {rtype!r}")
            for ef_ref in rel.get("effect_refs", []) if isinstance(rel.get("effect_refs", []), list) else []:
                if ef_ref not in declared_effects:
                    errs.append(f"edge {eid}: effect_ref {ef_ref!r} not declared on any action node")
            for rq_ref in rel.get("requirement_refs", []) if isinstance(rel.get("requirement_refs", []), list) else []:
                if rq_ref not in declared_requirements:
                    errs.append(f"edge {eid}: requirement_ref {rq_ref!r} not declared on any condition/state")
            for ev_ref in rel.get("evidence_ids", []) if isinstance(rel.get("evidence_ids", []), list) else []:
                if ev_ref not in ev_ids:
                    errs.append(f"edge {eid}: evidence_id {ev_ref!r} not found in evidence")

    for lp_idx, lp in enumerate(g.get("loops", []) if isinstance(g.get("loops", []), list) else []):
        if not isinstance(lp, dict):
            errs.append(f"loops[{lp_idx}]: must be an object {{id, edge_refs, retained_state}}, got {type(lp).__name__}")
            continue
        for eref in lp.get("edge_refs", []) if isinstance(lp.get("edge_refs", []), list) else []:
            if eref not in edge_ids:
                errs.append(f"loop edge_ref {eref!r} not found in edges")

    if g["nodes"] and "check" not in set(kinds.values()):
        errs.append("non-empty graph has no check node")
    if not errs:
        from .requirements import contract_errors
        errs.extend(contract_errors(g))
    return errs


def validate_node_implementation(
    impl: dict[str, Any],
    graphs: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Retain the legacy list-of-errors interface for both implementation versions."""
    return review_implementation(impl, graphs).errors
