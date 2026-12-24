"""Graph-derived constraints shared by the AGI producer and its validator."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from pydantic import TypeAdapter

from .ir import ConditionBinding, ConditionBindingOutput

CONDITION_BINDINGS = TypeAdapter(list[ConditionBinding])

LEGACY_AGI = "AGI-1.0"
DEFAULT_AGI = "AGI-1.1"
DECISION_SCHEMA_VERSION = "AGI-1.1-decision"
AGI_VERSIONS = (LEGACY_AGI, DEFAULT_AGI)
IMPORT_FIELDS = ("id", "from_node", "from_binding", "resource_id")
FORWARD_RELATIONS = ("flow", "dependency", "observation")
GIVEN_STATE_SCOPE = "given_state_execution"


def identifier(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def is_pre_round_at_round(value: Any) -> bool:
    """Only explicit integer 0 denotes pre-round (before round 1) initialization."""
    return type(value) is int and value == 0


def binding_pre_round_status(binding: dict[str, Any]) -> tuple[bool, Any]:
    """Validate optional at_round on a setup binding or its dict value.

    Omitted at_round defaults to 0 (pre-round). Any explicit non-zero or non-int
    value represents deferred or ambiguous timing and cannot prove pre-round readiness.
    """
    for container in (binding, binding.get("value")):
        if isinstance(container, dict) and "at_round" in container:
            raw = container["at_round"]
            if not is_pre_round_at_round(raw):
                return False, raw
    return True, 0


def setup_resources(node: dict[str, Any]) -> set[str]:
    """Only initialisation items define fixtures. Context can also appear in resource_refs."""
    if node.get("kind") != "setup":
        return set()
    resources = set()
    for item in node["configuration"]["items"]:
        refs = item.get("resource_refs") or [item.get("name")]
        resources.update(ref for ref in refs if identifier(ref))
    return resources


def pre_round_setup_resources(node: dict[str, Any]) -> set[str]:
    """Setup resources without deferred or ambiguous item-level at_round timing."""
    if node.get("kind") != "setup":
        return set()
    pre_round: set[str] = set()
    non_pre_round: set[str] = set()
    for item in node["configuration"]["items"]:
        refs = [ref for ref in (item.get("resource_refs") or [item.get("name")]) if identifier(ref)]
        if "at_round" in item and not is_pre_round_at_round(item["at_round"]):
            non_pre_round.update(refs)
        else:
            pre_round.update(refs)
    return pre_round - non_pre_round


def _strict_reachable(start: str, children: dict[str, set[str]]) -> set[str]:
    seen: set[str] = set()
    todo = list(children[start])
    while todo:
        cur = todo.pop()
        if cur in seen:
            continue
        seen.add(cur)
        todo.extend(children[cur] - seen)
    return seen


@dataclass(frozen=True)
class GraphProvenance:
    """Shared graph-level provenance facts used by both binding contracts and validation."""

    nodes_by_id: dict[str, dict[str, Any]]
    is_given_state: bool
    dom: dict[str, set[str]]
    reachable_from_roots: set[str]
    fwd_reach: dict[str, set[str]]
    all_reach: dict[str, set[str]]
    setup_entry_roots: set[str]
    reachable_from_other_roots: set[str]
    setup_owners: dict[str, set[str]]
    pre_round_res: dict[str, set[str]]

    def _setup_source_reason(self, source: str, resource_id: str, consumer: str) -> str | None:
        if source == consumer or source not in self.setup_owners.get(resource_id, set()):
            return "not_setup_owner"
        if resource_id not in self.pre_round_res.get(source, set()):
            return "setup_item_not_pre_round"
        if source in self.dom.get(consumer, set()):
            return None
        if consumer not in self.reachable_from_roots:
            return "unreachable_cycle"
        if consumer not in self.fwd_reach.get(source, set()):
            if consumer in self.all_reach.get(source, set()):
                return "loop_only_path"
            return "disconnected_source"
        if source in self.setup_entry_roots:
            if not self.is_given_state:
                return "scope_not_given_state"
            if consumer in self.reachable_from_other_roots:
                return "bypassed_by_other_path"
            return None
        return "bypassed_by_other_path"

    def guaranteed_setup_sources(self, consumer: str, resource_id: str) -> list[str]:
        return sorted(
            s
            for s in self.setup_owners.get(resource_id, set()) - {consumer}
            if self._setup_source_reason(s, resource_id, consumer) is None
        )

    def guaranteed_predecessors(self, consumer: str) -> list[str]:
        preds = set(self.dom.get(consumer, set()))
        if (
            self.is_given_state
            and consumer in self.reachable_from_roots
            and consumer not in self.reachable_from_other_roots
        ):
            for s in self.setup_entry_roots:
                if s != consumer and self.pre_round_res.get(s) and consumer in self.fwd_reach.get(s, set()):
                    preds.add(s)
        return sorted(preds)

    def check_import(
        self, consumer: str, source: str, resource_id: str, *, origin: str
    ) -> tuple[bool, str | None, list[str]]:
        """Evaluate whether source is statically proven to precede consumer for resource_id."""
        if origin == "step_output":
            allowed = sorted(self.dom.get(consumer, set()))
            if source in self.dom.get(consumer, set()):
                return True, None, allowed
            if consumer not in self.reachable_from_roots:
                reason = "unreachable_cycle"
            elif consumer not in self.fwd_reach.get(source, set()):
                reason = "loop_only_path" if consumer in self.all_reach.get(source, set()) else "disconnected_source"
            else:
                reason = "action_output_not_dominating"
            return False, reason, allowed
        allowed = self.guaranteed_setup_sources(consumer, resource_id)
        reason = self._setup_source_reason(source, resource_id, consumer)
        return reason is None, reason, allowed

    def node_contracts(self) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for nid, n in self.nodes_by_id.items():
            visible = set(n.get("resource_refs", []))
            req_setup = {
                rid: sorted(self.setup_owners[rid] - {nid})
                for rid in sorted(visible)
                if self.setup_owners.get(rid, set()) - {nid}
            }
            guaranteed_setup = {rid: self.guaranteed_setup_sources(nid, rid) for rid in req_setup}
            result[nid] = {
                "kind": n["kind"],
                "action_indices": list(range(1, len(n.get("actions", [])) + 1)),
                "setup_resources": sorted(setup_resources(n)),
                "visible_resources": sorted(visible),
                "required_setup_inputs": req_setup,
                "guaranteed_setup_inputs": guaranteed_setup,
                "guaranteed_predecessors": self.guaranteed_predecessors(nid),
                "strict_predecessors": sorted(self.dom[nid]),
            }
        return result


def graph_provenance(graph: dict[str, Any]) -> GraphProvenance:
    """Compute strict dominators and unconditional pre-round initial setup guarantees.

    AGP graphs can link the last action to its check by observation only. Treat
    all forward relations (flow, dependency, observation) as possible predecessor
    paths, never loop back-edges. A closed cycle without an entry provides no proof.

    Under scope=given_state_execution, entry-only setup roots (no incoming edges)
    jointly initialize pre-round (at_round=0) state before round 1 starts. A
    consumer node can rely on such a setup root for a specific pre-round setup
    resource only when forward-reachable from it and not reachable from any
    non-setup root that could bypass the pre-round phase. Action outputs and
    non-root setups remain governed strictly by all-paths dominance.
    """
    nodes_by_id = {n["id"]: n for n in graph["nodes"]}
    nodes = set(nodes_by_id)
    fwd_parents: dict[str, set[str]] = {n: set() for n in nodes}
    fwd_children: dict[str, set[str]] = defaultdict(set)
    all_parents: dict[str, set[str]] = {n: set() for n in nodes}
    all_children: dict[str, set[str]] = defaultdict(set)
    for edge in graph["edges"]:
        a, b = edge["from"], edge["to"]
        if a not in nodes or b not in nodes:
            continue
        rels = [r.get("type") for r in edge.get("relations", []) if isinstance(r, dict)]
        if rels:
            all_parents[b].add(a)
            all_children[a].add(b)
        if any(r in FORWARD_RELATIONS for r in rels):
            fwd_parents[b].add(a)
            fwd_children[a].add(b)
    roots = {n for n in nodes if not fwd_parents[n]}
    reachable = set(roots)
    todo = list(roots)
    while todo:
        for child in fwd_children[todo.pop()] - reachable:
            reachable.add(child)
            todo.append(child)
    interior = reachable - roots
    dom = {n: (set(reachable) if n in interior else {n}) for n in nodes}
    changed = True
    while changed:
        changed = False
        for n in interior:
            common = set.intersection(*(dom[p] for p in fwd_parents[n])) & reachable
            if dom[n] != common | {n}:
                dom[n] = common | {n}
                changed = True
    strict_dom = {n: dom[n] - {n} for n in nodes}

    case_obj = graph.get("case")
    is_given_state = isinstance(case_obj, dict) and case_obj.get("scope") == GIVEN_STATE_SCOPE
    setup_entry_roots = {n for n in nodes if nodes_by_id[n].get("kind") == "setup" and not all_parents[n]}
    joint_setup_roots = setup_entry_roots if is_given_state else set()
    other_roots = roots - joint_setup_roots
    reachable_from_other_roots = set(other_roots)
    todo = list(other_roots)
    while todo:
        for child in fwd_children[todo.pop()] - reachable_from_other_roots:
            reachable_from_other_roots.add(child)
            todo.append(child)

    setup_owners: dict[str, set[str]] = defaultdict(set)
    pre_round_res: dict[str, set[str]] = {}
    for nid, n in nodes_by_id.items():
        for rid in setup_resources(n):
            setup_owners[rid].add(nid)
        pre_round_res[nid] = pre_round_setup_resources(n)

    return GraphProvenance(
        nodes_by_id=nodes_by_id,
        is_given_state=is_given_state,
        dom=strict_dom,
        reachable_from_roots=reachable,
        fwd_reach={n: _strict_reachable(n, fwd_children) for n in nodes},
        all_reach={n: _strict_reachable(n, all_children) for n in nodes},
        setup_entry_roots=setup_entry_roots,
        reachable_from_other_roots=reachable_from_other_roots,
        setup_owners=dict(setup_owners),
        pre_round_res=pre_round_res,
    )


def graph_dominators(graph: dict[str, Any]) -> dict[str, set[str]]:
    """Strict dominators from a virtual entry. A loop back-edge cannot prove first use."""
    return graph_provenance(graph).dom


def node_contracts(graph: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return graph_provenance(graph).node_contracts()


def condition_bindings_schema(task: dict[str, Any] | None = None) -> dict[str, Any]:
    """Inline the model schema so the same property works inside either JSON document."""
    item = ConditionBindingOutput.model_json_schema()
    schema = {"type": "array", "items": item}
    if task:
        ids = [condition["id"] for condition in task["conditions"]]
        item["properties"]["condition_id"]["enum"] = ids
        schema.update(minItems=len(ids), maxItems=len(ids))
    return schema


def build_binding_contract(
    graph: dict[str, Any], precheck: dict[str, Any], inventory: dict[str, Any]
) -> dict[str, Any]:
    """Only advertise names and compatibility, never live file contents."""
    task = (graph.get("case") or {}).get("task_contract")
    tool_observations = {
        t["name"]: t["evidence"]
        for t in inventory.get("registered_mcp_tools", [])
        if isinstance(t, dict) and isinstance(t.get("name"), str) and isinstance(t.get("evidence"), dict)
    }
    return {
        "schema_version": DEFAULT_AGI,
        "decision_version": DECISION_SCHEMA_VERSION,
        "graph_id": graph["graph_id"],
        "compatible": precheck["compatible"],
        "nodes": node_contracts(graph),
        **({"task_contract": task, "condition_bindings_schema": condition_bindings_schema(task)}
           if task else {}),
        "capabilities": {
            "mcp": sorted(t["name"] for t in inventory.get("registered_mcp_tools", [])),
            "drivers": inventory.get("supported_driver_kinds", []),
            **({"mcp_schema_targets": inventory["official_mcp"]["local_schema_targets"]}
               if inventory.get("official_mcp") else {}),
            "mounts": [
                [m.get("pmas"), m["kind"]]
                for m in inventory.get("mounter_capabilities", [])
                if m.get("status") != "unsupported"
            ],
            "tool_observations": tool_observations,
        },
    }


def cited_actions(impl: dict[str, Any], graph: dict[str, Any]) -> set[tuple[str, int]]:
    """Track previous evidence coverage by action, not model-generated step IDs."""

    def objects(obj: dict[str, Any], key: str) -> list[dict[str, Any]]:
        value = obj.get(key)
        return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []

    sources = {s["id"] for s in objects(impl, "sources") if identifier(s.get("id"))}
    sizes = {n["id"]: len(n.get("actions", [])) for n in graph["nodes"]}
    cited = set()
    for rec in objects(impl, "nodes"):
        nid = rec.get("node_id")
        if rec.get("graph_id") != graph["graph_id"] or not identifier(nid) or nid not in sizes:
            continue
        for step in objects(rec, "steps"):
            i, refs = step.get("action_index"), step.get("source_refs")
            if (
                type(i) is int
                and 1 <= i <= sizes[nid]
                and isinstance(refs, list)
                and any(identifier(ref) and ref in sources for ref in refs)
            ):
                cited.add((nid, i))
    return cited


def binding_response_format(
    version: str, contract: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Optional wire-level shape hint for providers with json_schema support.

    The resource values are open-ended. Graph-specific rules still belong to the loader.
    """
    string = {"type": "string", "minLength": 1}
    refs = {"type": "array", "items": string}
    objects = {"type": "array", "items": {"type": "object"}}
    step = {
        "type": "object",
        "required": ["id", "action_index", "inputs", "outputs", "uses", "source_refs"],
        "properties": {
            "id": string,
            "action_index": {"type": "integer", "minimum": 1},
            **{key: refs for key in ("inputs", "outputs", "uses", "source_refs")},
        },
    }
    node = {
        "graph_id": string,
        "node_id": string,
        "readiness": string,
        "bindings": objects,
        "steps": {"type": "array", "items": step},
    }
    if version == DEFAULT_AGI:
        node["imports"] = {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": list(IMPORT_FIELDS),
                "properties": {key: string for key in IMPORT_FIELDS},
            },
        }
    implementation = {
        "type": "object",
        "required": ["schema_version", "graph_files", "sources", "nodes"],
        "properties": {
            "schema_version": {"const": version},
            "graph_files": objects,
            "sources": objects,
            "nodes": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": node,
                    "required": list(node),
                },
            },
        },
    }
    if version == DEFAULT_AGI:
        from .assembler import semantic_decision_schema

        bindings = (contract or {}).get("condition_bindings_schema")
        implementation["properties"]["condition_bindings"] = bindings or condition_bindings_schema()
        if bindings is not None:
            implementation["required"].append("condition_bindings")
        envelope = {
            "type": "object",
            "required": ["alignment_decision"],
            "anyOf": [
                {"required": ["binding_decision"]},
                {"required": ["node_implementation"]},
            ],
            "properties": {
                "alignment_decision": {"type": "object"},
                "binding_decision": semantic_decision_schema(contract),
                "node_implementation": implementation,
            },
        }
    else:
        envelope = {
            "type": "object",
            "required": ["alignment_decision", "node_implementation"],
            "properties": {"alignment_decision": {"type": "object"}, "node_implementation": implementation},
        }
    return {"type": "json_schema", "json_schema": {"name": "stage_b", "strict": False, "schema": envelope}}
