"""Load and structurally validate AGP-2.1 graphs and AGI-1.0 node_implementation.json (v7.3 section 7 & 9.1)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from dtap.casegraph.ir import PMAS_LEAVES

SIDES = {"attacker", "target", "environment", "experiment_controller"}
KINDS = {"action", "setup", "check"}
EDGE_REL_TYPES = {"flow", "dependency", "observation", "loop"}
IMPL_READINESS = {"specified", "requires_binding", "insufficient_evidence"}
SOURCE_KINDS = {"paper_exact", "paper_described", "reconstruction", "proposal", "unknown"}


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

    for key in ("entities", "nodes", "edges"):
        if not isinstance(g.get(key), list):
            errs.append(f"top-level field {key!r} must be a list")
    if errs:
        return errs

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
            else:
                for i_idx, it in enumerate(n["configuration"].get("items", []) if isinstance(n["configuration"].get("items", []), list) else []):
                    if not isinstance(it, dict):
                        errs.append(f"setup node {nid}.configuration.items[{i_idx}]: must be an object, got {type(it).__name__}")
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
    return errs


def validate_node_implementation(
    impl: dict[str, Any],
    graphs: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Validates an AGI-1.0 `node_implementation.json` file against v7.3 section 7.6 & 9.1."""
    errs: list[str] = []
    if not isinstance(impl, dict):
        return [f"node_implementation must be a JSON object, got {type(impl).__name__}"]
    if impl.get("schema_version") != "AGI-1.0":
        errs.append(f"schema_version must be AGI-1.0, got {impl.get('schema_version')!r}")
    for key in ("graph_files", "sources", "nodes"):
        if key not in impl:
            errs.append(f"missing top-level field in node_implementation: {key}")
        elif not isinstance(impl[key], list):
            errs.append(f"top-level field {key!r} must be a list, got {type(impl[key]).__name__}")
    if errs:
        return errs

    src_ids: set[str] = set()
    for s_idx, s in enumerate(impl.get("sources", [])):
        if not isinstance(s, dict):
            errs.append(f"sources[{s_idx}]: must be an object {{id, kind, source_file, locator, statement}}, got {type(s).__name__} {s!r}")
            continue
        sid = s.get("id")
        if not sid or sid in src_ids:
            errs.append(f"duplicate or missing source id {sid!r}")
        src_ids.add(sid)
        if s.get("kind") not in SOURCE_KINDS:
            errs.append(f"source {sid}: illegal kind {s.get('kind')!r}")

    seen_node_keys: set[tuple[str, str]] = set()
    for r_idx, rec in enumerate(impl.get("nodes", [])):
        if not isinstance(rec, dict):
            errs.append(f"nodes[{r_idx}]: must be an object, got {type(rec).__name__} {rec!r}")
            continue
        gid = rec.get("graph_id")
        nid = rec.get("node_id")
        key = (str(gid), str(nid))
        if key in seen_node_keys:
            errs.append(f"duplicate implementation record for {key}")
        seen_node_keys.add(key)

        if rec.get("readiness") not in IMPL_READINESS:
            errs.append(f"impl {gid}/{nid}: illegal readiness {rec.get('readiness')!r}")

        # Validate list-of-dict structure for every AGI-1.0 node collection before dereferencing
        list_fields: dict[str, list[dict[str, Any]]] = {}
        for lf, hint in (
            ("bindings", "{id, graph_resource_ref, kind, value, format, source_refs}"),
            ("algorithms", "{id, name, procedure, parameter_refs, source_refs}"),
            ("prompts", "{id, role, text, variables, parameter_refs, source_refs}"),
            ("parameters", "{id, name, value, value_type, source_refs}"),
            ("steps", "{id, action_index, instruction/description, inputs, outputs, uses, source_refs}"),
            ("gaps", "{id, affects, description, needed, blocking}"),
        ):
            raw_list = rec.get(lf, [])
            if not isinstance(raw_list, list):
                errs.append(f"impl {gid}/{nid}.{lf}: must be a list of objects {hint}, got {type(raw_list).__name__}")
                list_fields[lf] = []
                continue
            good_items: list[dict[str, Any]] = []
            for item_idx, item in enumerate(raw_list):
                if not isinstance(item, dict):
                    errs.append(
                        f"impl {gid}/{nid}.{lf}[{item_idx}]: must be an object {hint}, got {type(item).__name__} {item!r}"
                    )
                else:
                    good_items.append(item)
            list_fields[lf] = good_items

        bind_ids = {b["id"] for b in list_fields["bindings"] if "id" in b}
        alg_ids = {a["id"] for a in list_fields["algorithms"] if "id" in a}
        prm_ids = {p["id"] for p in list_fields["prompts"] if "id" in p}
        par_ids = {p["id"] for p in list_fields["parameters"] if "id" in p}
        usable_ids = alg_ids | prm_ids | par_ids

        for b in list_fields["bindings"]:
            for sref in b.get("source_refs", []) if isinstance(b.get("source_refs", []), list) else []:
                if sref not in src_ids:
                    errs.append(f"impl {gid}/{nid} binding {b.get('id')}: unknown source_ref {sref!r}")
            gref = b.get("graph_resource_ref")
            if gref is not None:
                if not isinstance(gref, dict):
                    errs.append(f"impl {gid}/{nid} binding {b.get('id')}: graph_resource_ref must be an object or null, got {type(gref).__name__}")
                elif graphs and gref.get("graph_id") in graphs:
                    g_res = {r["id"] for r in graphs[gref["graph_id"]].get("resources", []) if isinstance(r, dict) and "id" in r}
                    if gref.get("resource_id") not in g_res:
                        errs.append(
                            f"impl {gid}/{nid} binding {b.get('id')}: graph_resource_ref {gref} not in graph resources"
                        )

        for pr in list_fields["prompts"]:
            for pref in pr.get("parameter_refs", []) if isinstance(pr.get("parameter_refs", []), list) else []:
                if pref not in par_ids:
                    errs.append(f"impl {gid}/{nid} prompt {pr.get('id')}: unknown parameter_ref {pref!r}")
            for v_idx, var in enumerate(pr.get("variables", []) if isinstance(pr.get("variables", []), list) else []):
                if not isinstance(var, dict):
                    errs.append(f"impl {gid}/{nid} prompt {pr.get('id')} variables[{v_idx}]: must be an object, got {type(var).__name__}")
                    continue
                bref = var.get("binding_ref")
                if bref is not None and bref not in bind_ids:
                    errs.append(f"impl {gid}/{nid} prompt {pr.get('id')}: unknown variable binding_ref {bref!r}")
            for sref in pr.get("source_refs", []) if isinstance(pr.get("source_refs", []), list) else []:
                if sref not in src_ids:
                    errs.append(f"impl {gid}/{nid} prompt {pr.get('id')}: unknown source_ref {sref!r}")

        for alg in list_fields["algorithms"]:
            for pref in alg.get("parameter_refs", []) if isinstance(alg.get("parameter_refs", []), list) else []:
                if pref not in par_ids:
                    errs.append(f"impl {gid}/{nid} algorithm {alg.get('id')}: unknown parameter_ref {pref!r}")
            for sref in alg.get("source_refs", []) if isinstance(alg.get("source_refs", []), list) else []:
                if sref not in src_ids:
                    errs.append(f"impl {gid}/{nid} algorithm {alg.get('id')}: unknown source_ref {sref!r}")

        covered_action_indices: set[int] = set()
        for st in list_fields["steps"]:
            if isinstance(st.get("action_index"), int):
                covered_action_indices.add(st["action_index"])
            st_in = st.get("inputs", []) if isinstance(st.get("inputs", []), list) else []
            st_out = st.get("outputs", []) if isinstance(st.get("outputs", []), list) else []
            for iref in st_in + st_out:
                if iref not in bind_ids:
                    errs.append(f"impl {gid}/{nid} step {st.get('id')}: unknown binding ref {iref!r}")
            for uref in st.get("uses", []) if isinstance(st.get("uses", []), list) else []:
                if uref not in usable_ids:
                    errs.append(f"impl {gid}/{nid} step {st.get('id')}: unknown uses ref {uref!r}")
            for sref in st.get("source_refs", []) if isinstance(st.get("source_refs", []), list) else []:
                if sref not in src_ids:
                    errs.append(f"impl {gid}/{nid} step {st.get('id')}: unknown source_ref {sref!r}")

        if graphs and gid in graphs:
            g_nodes = {n["id"]: n for n in graphs[gid].get("nodes", []) if isinstance(n, dict) and "id" in n}
            if nid not in g_nodes:
                errs.append(f"orphan implementation record {gid}/{nid} not present in graph")
            else:
                expected_idxs = set(range(1, len(g_nodes[nid].get("actions", [])) + 1))
                missing_idxs = expected_idxs - covered_action_indices
                if missing_idxs:
                    errs.append(f"impl {gid}/{nid}: main graph actions {sorted(missing_idxs)} have no covering step")

    if graphs:
        for gid, g in graphs.items():
            if not g.get("nodes"):
                continue  # empty insufficient-evidence placeholder graphs must NOT have fake impl records
            for n in g.get("nodes", []):
                if (gid, n["id"]) not in seen_node_keys:
                    errs.append(f"graph {gid} node {n['id']} ({n['kind']}) missing from node_implementation.json")

    return errs
