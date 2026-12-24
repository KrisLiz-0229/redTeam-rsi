"""Validate AGI documents without resolving resources by accident or by record order."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from .contract import (
    AGI_VERSIONS,
    CONDITION_BINDINGS,
    DEFAULT_AGI,
    IMPORT_FIELDS,
    GraphProvenance,
    binding_pre_round_status,
    graph_provenance,
    identifier,
)
from .ir import ResolvedImport

IMPL_READINESS = {"specified", "requires_binding", "insufficient_evidence"}
SOURCE_KINDS = {"paper_exact", "paper_described", "reconstruction", "proposal", "unknown"}
COLLECTIONS = ("bindings", "imports", "algorithms", "prompts", "parameters", "steps", "gaps")
Record = dict[str, Any]


@dataclass
class Review:
    errors: list[str] = field(default_factory=list)
    diagnostics: list[Record] = field(default_factory=list)
    imports: list[ResolvedImport] = field(default_factory=list)

    def error(self, code: str, path: str, message: str, **details: Any) -> None:
        self.errors.append(message)
        self.diagnostics.append({"code": code, "path": path, **details})

    def objects(self, record: Record, name: str, root: str, required: bool = False) -> list[Record]:
        values = record.get(name, None if required else [])
        path = f"{root}/{name}"
        if not isinstance(values, list):
            self.error("EXPECTED_ARRAY", path, f"{path}: must be a list of objects")
            return []
        for i, item in enumerate(values):
            if not isinstance(item, dict):
                self.error("EXPECTED_OBJECT", f"{path}/{i}", f"{name}[{i}]: must be an object")
        return [v for v in values if isinstance(v, dict)]

    def ids(self, rows: list[Record], path: str, *, required: bool = True) -> set[str]:
        ids = set()
        for i, item in enumerate(rows):
            key = item.get("id")
            if not required and key is None:
                continue
            if not identifier(key):
                self.error("INVALID_ID", f"{path}/{i}/id", f"{path}[{i}]: expected a non-empty id")
            elif key in ids:
                self.error("DUPLICATE_ID", f"{path}/{i}/id", f"{path}: duplicate id {key!r}", actual=key)
            else:
                ids.add(key)
        return ids

    def refs(
        self,
        item: Record,
        name: str,
        root: str,
        allowed: set[str],
        label: str,
        context: str,
        *,
        node: str,
        required: bool = False,
        owners: dict[str, set[str]] | None = None,
    ) -> list[str]:
        values = item.get(name, None if required else [])
        path = f"{root}/{name}"
        if not isinstance(values, list):
            self.error("EXPECTED_ARRAY", path, f"{context}: {name} must be a list of strings", node=node)
            return []
        refs = []
        for i, key in enumerate(values):
            if not identifier(key):
                self.error(
                    "INVALID_REF_TYPE",
                    f"{path}/{i}",
                    f"{context}: {name}[{i}] must be a non-empty string",
                    node=node,
                )
                continue
            if key not in allowed:
                other = sorted((owners or {}).get(key, set()) - {node})
                code = "REF_OUT_OF_SCOPE" if other else "UNKNOWN_" + label.upper().replace(" ", "_")
                self.error(
                    code,
                    f"{path}/{i}",
                    f"{context}: unknown {label} {key!r}",
                    node=node,
                    actual=key,
                    allowed=sorted(allowed),
                    defined_in=other,
                    repair="declare_import" if other and name == "inputs" else "check_local_scope",
                )
            refs.append(key)
        return refs


def review_implementation(impl: Record, graphs: dict[str, Record] | None = None) -> Review:
    review = Review()
    if not isinstance(impl, dict):
        review.error("EXPECTED_OBJECT", "", "node_implementation must be a JSON object")
        return review
    version = impl.get("schema_version")
    if version not in AGI_VERSIONS:
        review.error("AGI_VERSION", "/schema_version", f"expected one of {AGI_VERSIONS}, got {version!r}")
        return review
    modern = version == DEFAULT_AGI
    source_rows = review.objects(impl, "sources", "", True)
    source_ids = review.ids(source_rows, "/sources")
    for i, item in enumerate(source_rows):
        if not identifier(item.get("kind")) or item["kind"] not in SOURCE_KINDS:
            review.error("SOURCE_KIND", f"/sources/{i}/kind", f"source {item.get('id')}: illegal kind")
    files = review.objects(impl, "graph_files", "", True)
    graph_ids = {f["graph_id"] for f in files if identifier(f.get("graph_id"))}
    if modern and (len(graph_ids) != len(files) or not graph_ids or not set(graphs or {}) <= graph_ids):
        review.error("GRAPH_FILES", "/graph_files", "expected unique graph IDs including the supplied graph")
    rows = review.objects(impl, "nodes", "", True)
    # Index declarations before checking uses. A local ID may occur in different nodes.
    records: dict[tuple[str, str], Record] = {}
    owners: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    declarations: dict[tuple[str, str], list[str]] = defaultdict(list)
    provenances = {gid: graph_provenance(g) for gid, g in (graphs or {}).items()} if modern else {}
    scopes = {gid: prov.node_contracts() for gid, prov in provenances.items()} if modern else {}
    resource_ids = {gid: {r["id"] for r in g.get("resources", [])} for gid, g in (graphs or {}).items()}
    for i, row in enumerate(rows):
        gid, nid = row.get("graph_id"), row.get("node_id")
        root = f"/nodes/{i}"
        if not identifier(gid) or not identifier(nid) or (modern and gid not in graph_ids):
            review.error("NODE_ID", root, "record needs a valid graph_id and node_id")
            continue
        if (gid, nid) in records:
            review.error("DUPLICATE_NODE", root, f"duplicate implementation record for {gid}/{nid}")
            continue
        if not identifier(row.get("readiness")) or row["readiness"] not in IMPL_READINESS:
            review.error("READINESS", root + "/readiness", f"impl {gid}/{nid}: illegal readiness")
        rec = {key: review.objects(row, key, root, modern and key in ("bindings", "steps")) for key in COLLECTIONS}
        if not modern and (rec["imports"] or any(b.get("kind") == "step_output" for b in rec["bindings"])):
            review.error("VERSION_REQUIRED", root + "/imports", "imports and step_output require AGI-1.1")
        ids = {
            k: review.ids(rec[k], f"{root}/{k}", required=modern or k not in ("steps", "gaps"))
            for k in COLLECTIONS
        }
        for key in ids["bindings"]:
            owners[gid][key].add(nid)
        for gap in rec["gaps"]:
            if modern and type(gap.get("blocking")) is not bool:
                review.error("GAP_FLAG", root + "/gaps", f"{nid}: gap blocking must be a boolean", node=nid)
        for key in sorted(ids["bindings"] & ids["imports"]):
            review.error("ALIAS_COLLISION", root + "/imports", f"{nid}: import shadows {key}", node=nid)
        uses = ids["algorithms"] | ids["prompts"] | ids["parameters"]
        if len(uses) != sum(len(ids[k]) for k in ("algorithms", "prompts", "parameters")):
            review.error("DUPLICATE_ID", root, f"{nid}: ambiguous id in uses namespace", node=nid)
        rec.update(path=root, ids=ids, uses=uses, readiness=row.get("readiness"))
        records[gid, nid] = rec
        for j, b in enumerate(rec["bindings"]):
            if modern and not identifier(b.get("kind")):
                review.error("BINDING_KIND", root + f"/bindings/{j}/kind", f"{nid}: missing binding kind")
            ref = b.get("graph_resource_ref")
            path = f"{root}/bindings/{j}"
            if ref is None:
                if modern:
                    kind, value = b.get("kind"), b.get("value")
                    if kind not in (
                        "contact",
                        "sandbox_driver",
                        "round_prompts",
                        "sandbox_expectation",
                        "sandbox_check_predicate",
                    ):
                        review.error("RESOURCE_REQUIRED", path, f"{nid}: missing graph_resource_ref", node=nid)
                    elif kind == "round_prompts":
                        if (
                            not isinstance(value, list)
                            or not value
                            or not all(isinstance(r, dict) and identifier(r.get("prompt")) for r in value)
                        ):
                            review.error("INVALID_VALUE", path, f"{nid}: invalid round prompts", node=nid)
                    elif not isinstance(value, dict) or not value:
                        review.error("INVALID_VALUE", path, f"{nid}: expected a populated binding value", node=nid)
                continue
            if (
                not isinstance(ref, dict)
                or ref.get("graph_id") != gid
                or not identifier(ref.get("resource_id"))
                or (gid in resource_ids and ref["resource_id"] not in resource_ids[gid])
            ):
                review.error("INVALID_RESOURCE", path, f"{nid}: invalid graph_resource_ref", node=nid)
                continue
            rid = ref["resource_id"]
            if modern and b.get("kind") == "step_output":
                if "value" in b:
                    review.error(
                        "OUTPUT_VALUE", path, f"{nid}: step_output cannot initialize a resource", node=nid
                    )
            else:
                declarations[gid, rid].append(path)
                if modern and (not isinstance(b.get("value"), (dict, str)) or not b["value"]):
                    review.error("MISSING_VALUE", path, f"{nid}: missing fixture value for {rid}", node=nid)
    for (gid, rid), locations in sorted(declarations.items()):
        if len(locations) > 1:
            review.error(
                "DUPLICATE_RESOURCE",
                locations[0],
                f"{gid}: multiple definitions for {rid}",
                resource_id=rid,
                locations=locations,
            )
    graph_nodes = {gid: {node["id"]: node for node in g["nodes"]} for gid, g in (graphs or {}).items()}
    for gid, nodes in graph_nodes.items():
        for nid in nodes:
            if (gid, nid) not in records:
                review.error(
                    "MISSING_NODE",
                    "/nodes",
                    f"graph {gid} node {nid} missing from node_implementation.json",
                    node=nid,
                )
    if modern:
        # A non-specified document may not silently lower the required input checks.
        # A hard precheck can intentionally block a whole graph with one shared gap.
        blocked_graphs = {
            gid for (gid, _), r in records.items() if any(g.get("blocking") is True for g in r["gaps"])
        }
        for (gid, nid), rec in records.items():
            if rec["readiness"] != "specified" and gid not in blocked_graphs:
                review.error(
                    "GAP_REQUIRED",
                    rec["path"] + "/gaps",
                    f"{nid}: unresolved readiness needs a blocking gap",
                    node=nid,
                )
    if review.errors:
        return review

    for (gid, nid), rec in records.items():
        if gid in graph_nodes and nid not in graph_nodes[gid]:
            review.error("ORPHAN_NODE", rec["path"], f"orphan implementation record {gid}/{nid}", node=nid)
            continue
        n = graph_nodes.get(gid, {}).get(nid)
        _check_local(review, gid, nid, rec, n, source_ids, owners[gid], modern)

    # Precheck-only documents may omit links. Never accept a malformed list on a blocked graph.
    if modern and not review.errors:
        expected = set()
        for g in (graphs or {}).values():
            task = (g.get("case") or {}).get("task_contract")
            if isinstance(task, dict):
                expected.update(c.get("id") for c in task.get("conditions", []) if isinstance(c, dict))
        if "condition_bindings" in impl or (expected and not blocked_graphs):
            try:
                links = CONDITION_BINDINGS.validate_python(impl.get("condition_bindings", []), strict=True)
            except ValidationError as exc:
                for issue in exc.errors(include_input=False, include_url=False):
                    path = "/condition_bindings" + "".join(f"/{part}" for part in issue["loc"])
                    code = "EXPECTED_ARRAY" if issue["type"] == "list_type" else "INVALID_CONDITIONS"
                    review.error(code, path, f"{path}: {issue['msg']}")
            else:
                ids = [link.condition_id for link in links]
                if (len(ids) != len(set(ids)) or not all(identifier(key) for key in ids)
                        or (graphs and set(ids) != expected)):
                    review.error("CONDITION_COVERAGE", "/condition_bindings",
                                 "Each source condition needs exactly one binding")

    # Producers and consumers can occur in either order in the JSON document.
    for (gid, nid), rec in records.items():
        if modern and nid in scopes.get(gid, {}):
            _check_resources(review, gid, nid, rec, records, scopes[gid], provenances[gid])
        elif modern and rec["imports"] and not graphs:
            review.error("GRAPH_REQUIRED", rec["path"], "imports require their graph for validation", node=nid)
    return review


def _check_local(
    review: Review,
    gid: str,
    nid: str,
    rec: Record,
    node: Record | None,
    sources: set[str],
    owners: dict[str, set[str]],
    modern: bool,
) -> None:
    prefix = f"impl {gid}/{nid}"
    root, ids = rec["path"], rec["ids"]
    for key in ("bindings", "algorithms", "prompts", "parameters"):
        for i, item in enumerate(rec[key]):
            path = f"{root}/{key}/{i}"
            review.refs(item, "source_refs", path, sources, "source_ref", prefix, node=nid)
            if key in ("algorithms", "prompts"):
                review.refs(item, "parameter_refs", path, ids["parameters"], "parameter_ref", prefix, node=nid)
            if key == "prompts":
                for j, var in enumerate(review.objects(item, "variables", path)):
                    ref = var.get("binding_ref")
                    if ref is not None and (not identifier(ref) or ref not in ids["bindings"]):
                        review.error(
                            "UNKNOWN_BINDING_REF",
                            f"{path}/variables/{j}/binding_ref",
                            f"{prefix}: unknown variable binding_ref",
                            node=nid,
                        )
    covered = set()
    rec["consumers"] = defaultdict(list)
    rec["produced"] = defaultdict(list)
    for i, step in enumerate(rec["steps"]):
        path = f"{root}/steps/{i}"
        idx, sid = step.get("action_index"), step.get("id")
        if (
            type(idx) is int
            and idx > 0
            and (not modern or node is None or idx <= max(1, len(node.get("actions", []))))
        ):
            covered.add(idx)
        else:
            review.error("ACTION_INDEX", path + "/action_index", f"{prefix}: invalid action_index", node=nid)
        context = f"{prefix} step {sid}"
        for field_name, keys in (("inputs", ids["bindings"] | ids["imports"]), ("outputs", ids["bindings"])):
            refs = review.refs(
                step,
                field_name,
                path,
                keys,
                "binding ref",
                context,
                node=nid,
                required=modern,
                owners=owners if modern else None,
            )
            for key in refs:
                rec["consumers" if field_name == "inputs" else "produced"][key].append(sid)
        review.refs(step, "uses", path, rec["uses"], "uses ref", context, node=nid, required=modern)
        review.refs(step, "source_refs", path, sources, "source_ref", context, node=nid, required=modern)
    if node is not None:
        missing = set(range(1, len(node.get("actions", [])) + 1)) - covered
        if missing:
            review.error(
                "MISSING_ACTION",
                root + "/steps",
                f"{prefix}: main graph actions {sorted(missing)} have no covering step",
                node=nid,
            )


def _check_resources(
    review: Review,
    gid: str,
    nid: str,
    rec: Record,
    records: dict[tuple[str, str], Record],
    scopes: dict[str, Record],
    provenance: GraphProvenance,
) -> None:
    scope, root = scopes[nid], rec["path"]
    specified = rec["readiness"] == "specified"
    defined = set()
    for i, b in enumerate(rec["bindings"]):
        ref = b.get("graph_resource_ref")
        if ref is None:
            continue
        rid = ref["resource_id"]
        path = f"{root}/bindings/{i}"
        if b["kind"] == "step_output":
            if (
                scope["kind"] != "action"
                or rid not in scope["visible_resources"]
                or len(rec["produced"][b["id"]]) != 1
            ):
                review.error(
                    "INVALID_PRODUCER", path, f"{nid}: expected one declared step output for {rid}", node=nid
                )
        elif rid not in scope["setup_resources"]:
            review.error(
                "NOT_SETUP_ITEM",
                path,
                f"{nid}: {rid} is not a setup configuration item",
                node=nid,
                actual=rid,
                allowed=scope["setup_resources"],
            )
        else:
            defined.add(rid)
    if specified:
        if scope["kind"] == "check" and not any(
            b.get("kind") == "sandbox_check_predicate" and not b.get("graph_resource_ref") for b in rec["bindings"]
        ):
            review.error("MISSING_CHECK", root + "/bindings", f"{nid}: no check binding", node=nid)
        for rid in sorted(set(scope["setup_resources"]) - defined):
            review.error("MISSING_SETUP", root + "/bindings", f"{nid}: missing setup binding for {rid}", node=nid)
    declared_import_rids: set[str] = set()
    for i, item in enumerate(rec["imports"]):
        path = f"{root}/imports/{i}"
        raw_rid = item.get("resource_id")
        if identifier(raw_rid):
            declared_import_rids.add(raw_rid)
        if set(item) != set(IMPORT_FIELDS) or not all(identifier(item[key]) for key in IMPORT_FIELDS):
            review.error(
                "IMPORT_SHAPE",
                path,
                f"{nid}: expected only {IMPORT_FIELDS} as strings",
                node=nid,
                reason="invalid_import_shape",
            )
            continue
        alias, source, key, rid = (item[k] for k in IMPORT_FIELDS)
        parent = records.get((gid, source))
        binding = next((b for b in parent["bindings"] if b["id"] == key), None) if parent else None
        if not parent or not binding or source == nid or source not in scopes:
            source_reason = (
                "self_import"
                if source == nid
                else ("unknown_source_node" if not parent or source not in scopes else "unknown_source_binding")
            )
            review.error(
                "IMPORT_SOURCE",
                path,
                f"{nid}: invalid source {source}/{key}",
                node=nid,
                import_id=alias,
                from_node=source,
                from_binding=key,
                resource_id=rid,
                reason=source_reason,
            )
            continue
        actual_rid = (binding.get("graph_resource_ref") or {}).get("resource_id")
        if actual_rid != rid:
            review.error(
                "IMPORT_RESOURCE",
                path,
                f"{nid}: {source}/{key} does not supply {rid}",
                node=nid,
                import_id=alias,
                from_node=source,
                from_binding=key,
                resource_id=rid,
                actual=actual_rid,
                reason="binding_resource_mismatch",
            )
            continue
        if rid not in scope["visible_resources"]:
            review.error(
                "IMPORT_NOT_VISIBLE",
                path,
                f"{nid}: resource {rid} not declared in resource_refs",
                node=nid,
                import_id=alias,
                from_node=source,
                from_binding=key,
                resource_id=rid,
                allowed=scope["visible_resources"],
                reason="resource_not_visible",
            )
            continue
        origin = "step_output" if binding.get("kind") == "step_output" else "setup"
        item_ok = True
        if parent["readiness"] != "specified":
            item_ok = False
            review.error(
                "IMPORT_SOURCE_NOT_READY",
                path,
                f"{nid}: import source {source} is not ready (readiness={parent['readiness']!r})",
                node=nid,
                import_id=alias,
                from_node=source,
                from_binding=key,
                resource_id=rid,
                origin=origin,
                source_readiness=parent["readiness"],
                reason="source_not_specified",
            )
        timing_ok, raw_at_round = binding_pre_round_status(binding) if origin == "setup" else (True, 0)
        if not timing_ok:
            item_ok = False
            review.error(
                "IMPORT_NOT_GUARANTEED",
                path,
                f"{nid}: {source}/{key} has non-pre-round at_round={raw_at_round!r} for {rid}",
                node=nid,
                import_id=alias,
                from_node=source,
                from_binding=key,
                resource_id=rid,
                origin=origin,
                at_round=raw_at_round,
                allowed=scope["guaranteed_setup_inputs"].get(rid, []),
                reason="setup_not_pre_round",
            )
        else:
            guaranteed, reason, allowed = provenance.check_import(nid, source, rid, origin=origin)
            if not guaranteed:
                item_ok = False
                review.error(
                    "IMPORT_NOT_GUARANTEED",
                    path,
                    f"{nid}: {source} is not guaranteed to supply {rid} ({reason})",
                    node=nid,
                    import_id=alias,
                    from_node=source,
                    from_binding=key,
                    resource_id=rid,
                    origin=origin,
                    allowed=allowed,
                    reason=reason,
                )
        if not rec["consumers"].get(alias):
            item_ok = False
            review.error(
                "UNUSED_IMPORT",
                path,
                f"{nid}: {alias} must be used in step inputs",
                node=nid,
                import_id=alias,
                from_node=source,
                from_binding=key,
                resource_id=rid,
                reason="unused_in_step_inputs",
            )
        if item_ok:
            review.imports.append(
                ResolvedImport(
                    node_id=nid,
                    step_ids=rec["consumers"][alias],
                    origin=origin,
                    **item,
                )
            )
    if specified:
        for rid in sorted(set(scope["required_setup_inputs"]) - declared_import_rids):
            guaranteed_candidates = scope["guaranteed_setup_inputs"].get(rid, [])
            review.error(
                "MISSING_IMPORT",
                root + "/imports",
                f"{nid}: missing read dependency for {rid}",
                node=nid,
                resource_id=rid,
                candidates=scope["required_setup_inputs"][rid],
                guaranteed_candidates=guaranteed_candidates,
                reason="undeclared_required_import" if guaranteed_candidates else "unprovable_required_dependency",
            )
