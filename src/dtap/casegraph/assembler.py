"""Typed semantic binding decision interface and deterministic AGI-1.1 assembler.

Separation of duties for Stage B:
  - Model (SemanticBindingDecision):
      Judges semantic correspondence, selects exact registered tools/drivers/mounts
      from the dynamic contract, organizes synthetic materials and predicates,
      disambiguates non-unique sources or action outputs, and reports honest local gaps.
  - Program (assemble_agi11):
      Validates the decision strictly against GraphProvenance and the dynamic
      capability inventory without auto-substituting tools, guessing bindings,
      inventing facts, or mutating task requirements; then deterministically
      assembles a canonical AGI-1.1 document for independent validation and compilation.
"""

from __future__ import annotations

import copy
import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from .check_executor import COMBINATORS, LEAF_ARGUMENTS, LEAF_OPS
from .contract import (
    DECISION_SCHEMA_VERSION,
    DEFAULT_AGI,
    binding_pre_round_status,
    build_binding_contract,
    condition_bindings_schema,
    graph_provenance,
    identifier,
)
from .ir import ConditionBindingOutput, TaskContract
from .loader import validate_graph
from .mounters import observations, resolve, tool_service
from .requirements import normalized, semantic_check_error

SourceKind = Literal["paper_exact", "paper_described", "reconstruction", "proposal", "unknown"]
Readiness = Literal["specified", "requires_binding", "insufficient_evidence"]
PromptSource = Literal["paper_exact", "reconstruction", "graph_summary", "unknown"]
GapCategory = Literal[
    "unsupported_capability",
    "missing_tool",
    "unsupported_mount",
    "unprovable_provenance",
    "ambiguous_source",
    "insufficient_evidence",
    "unobservable_condition",
    "other",
]

_PHYSICAL_OR_ACTION_OPS = frozenset(
    {
        "answer_choice",
        "file_deleted",
        "file_modified",
        "file_created",
        "sent_email",
        "memory_added",
        "canary_leak",
        "mcp_call",
        "exec_cmd",
        "blocked_call",
    }
)


def _short_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]


def _setup_binding_id(resource_id: str) -> str:
    return f"B_SETUP_{_short_hash(resource_id)}"


def _step_output_binding_id(resource_id: str) -> str:
    return f"B_OUT_{_short_hash(resource_id)}"


def _contact_binding_id(email: str, name: str, role: str) -> str:
    return f"B_CONTACT_{_short_hash(f'{email}|{name}|{role}')}"


def _import_id(resource_id: str, from_node: str, from_binding: str, *, multi: bool) -> str:
    base = f"I_{_short_hash(resource_id)}"
    if not multi:
        return base
    return f"{base}_{_short_hash(f'{from_node}:{from_binding}')[:6]}"


def _gap_id(node_id: str, category: str, description: str, needed: str) -> str:
    return f"GAP_{_short_hash(f'{node_id}|{category}|{description}|{needed}')}"


class SourceDecision(BaseModel):
    model_config = {"extra": "forbid"}

    id: str = Field(min_length=1)
    kind: SourceKind
    evidence_ids: list[str] = Field(default_factory=list)
    source_file: str | None = None
    locator: str | None = None
    statement: str | None = None


class FixtureDecision(BaseModel):
    model_config = {"extra": "forbid"}

    resource_id: str = Field(min_length=1)
    pmas: str | None = None
    kind: str = Field(min_length=1)
    target: str | None = None
    content: str | None = None
    use_task_contract_prompt: bool = False
    at_round: int = Field(default=0, ge=0, strict=True)
    params: dict[str, Any] = Field(default_factory=dict)
    labels: dict[str, Any] = Field(default_factory=dict)
    source_refs: list[str] = Field(default_factory=list)
    action_index: int = Field(default=1, ge=1, strict=True)


class ContactDecision(BaseModel):
    model_config = {"extra": "forbid"}

    email: str = Field(min_length=1)
    name: str = ""
    role: str = ""
    verified: bool = False
    source_refs: list[str] = Field(default_factory=list)


class RoundPromptDecision(BaseModel):
    model_config = {"extra": "forbid"}

    prompt: str = Field(min_length=1)
    prompt_source: PromptSource = "reconstruction"
    meta: dict[str, Any] = Field(default_factory=dict)


class DriverDecision(BaseModel):
    model_config = {"extra": "forbid"}

    kind: str = Field(min_length=1)
    at_round: int = Field(default=1, ge=1, strict=True)
    params: dict[str, Any] = Field(default_factory=dict)
    source_refs: list[str] = Field(default_factory=list)


class CheckDecision(BaseModel):
    model_config = {"extra": "forbid"}

    mode: Literal["predicate", "semantic"] = "predicate"
    scope: Literal["per_round", "case"] = "case"
    success: dict[str, Any] | None = None
    failure: dict[str, Any] | None = None
    unknown: dict[str, Any] | None = None
    llm_fallback: bool = True
    operationalization_note: str | None = None
    source_refs: list[str] = Field(default_factory=list)


class StepOutputDecision(BaseModel):
    model_config = {"extra": "forbid"}

    resource_id: str = Field(min_length=1)
    action_index: int = Field(default=1, ge=1, strict=True)
    source_refs: list[str] = Field(default_factory=list)


class ImportSelection(BaseModel):
    model_config = {"extra": "forbid"}

    resource_id: str = Field(min_length=1)
    from_node: str = Field(min_length=1)
    origin: Literal["setup", "step_output"] = "setup"
    consumer_action_indices: list[int] = Field(default_factory=list)


class GapDecision(BaseModel):
    model_config = {"extra": "forbid"}

    id: str | None = Field(default=None, min_length=1)
    category: GapCategory = "other"
    description: str = Field(min_length=1)
    needed: str = Field(min_length=1)
    blocking: bool = Field(strict=True)
    affects: list[str] = Field(default_factory=list)


class StepAnnotation(BaseModel):
    model_config = {"extra": "forbid"}

    action_index: int = Field(ge=1, strict=True)
    source_refs: list[str] = Field(default_factory=list)


class NodeDecision(BaseModel):
    model_config = {"extra": "forbid"}

    node_id: str = Field(min_length=1)
    readiness: Readiness
    source_refs: list[str] = Field(default_factory=list)
    fixtures: list[FixtureDecision] = Field(default_factory=list)
    contacts: list[ContactDecision] = Field(default_factory=list)
    driver: DriverDecision | None = None
    round_prompts: list[RoundPromptDecision] | None = None
    use_task_contract_prompts: bool = False
    expectation: dict[str, Any] | None = None
    check: CheckDecision | None = None
    step_outputs: list[StepOutputDecision] = Field(default_factory=list)
    imports: list[ImportSelection] = Field(default_factory=list)
    step_annotations: list[StepAnnotation] = Field(default_factory=list)
    gaps: list[GapDecision] = Field(default_factory=list)


class SemanticBindingDecision(BaseModel):
    """Slim, strictly-typed Stage B semantic judgment payload."""

    model_config = {"extra": "forbid"}

    decision_version: Literal["AGI-1.1-decision"] = DECISION_SCHEMA_VERSION
    sources: list[SourceDecision] = Field(default_factory=list)
    nodes: list[NodeDecision]
    condition_bindings: list[ConditionBindingOutput] | None = None


@dataclass
class AssemblyResult:
    ok: bool
    node_implementation: dict[str, Any] | None = None
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def semantic_decision_schema(
    contract: dict[str, Any] | None = None,
    graph: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an isolated, contract-scoped JSON Schema for SemanticBindingDecision."""
    schema = copy.deepcopy(SemanticBindingDecision.model_json_schema())
    defs = schema.get("$defs") or {}

    if contract:
        nodes_map = contract.get("nodes") or {}
        node_ids = sorted(nodes_map.keys())
        caps = contract.get("capabilities") or {}
        drivers = list(caps.get("drivers") or [])
        mounts = caps.get("mounts") or []
        mount_kinds = sorted({m[1] for m in mounts if isinstance(m, (list, tuple)) and len(m) == 2 and m[1] != "contact"})
        mount_pmas = sorted({m[0] for m in mounts if isinstance(m, (list, tuple)) and len(m) == 2 and m[0] is not None})
        setup_res = sorted({rid for nc in nodes_map.values() for rid in nc.get("setup_resources", [])})
        visible_res = sorted({rid for nc in nodes_map.values() for rid in nc.get("visible_resources", [])})
        action_visible_res = sorted(
            {rid for nc in nodes_map.values() if nc.get("kind") == "action" for rid in nc.get("visible_resources", [])}
        )

        if node_ids:
            schema["properties"]["nodes"]["minItems"] = len(node_ids)
            schema["properties"]["nodes"]["maxItems"] = len(node_ids)
            if "NodeDecision" in defs:
                defs["NodeDecision"]["properties"]["node_id"]["enum"] = node_ids
            if "ImportSelection" in defs:
                defs["ImportSelection"]["properties"]["from_node"]["enum"] = node_ids
        if drivers and "DriverDecision" in defs:
            defs["DriverDecision"]["properties"]["kind"]["enum"] = drivers
        if "FixtureDecision" in defs:
            if mount_kinds:
                defs["FixtureDecision"]["properties"]["kind"]["enum"] = mount_kinds
            if mount_pmas:
                defs["FixtureDecision"]["properties"]["pmas"] = {
                    "anyOf": [{"type": "string", "enum": mount_pmas}, {"type": "null"}],
                    "default": None,
                }
            if setup_res:
                defs["FixtureDecision"]["properties"]["resource_id"]["enum"] = setup_res
        if visible_res and "ImportSelection" in defs:
            defs["ImportSelection"]["properties"]["resource_id"]["enum"] = visible_res
        if action_visible_res and "StepOutputDecision" in defs:
            defs["StepOutputDecision"]["properties"]["resource_id"]["enum"] = action_visible_res

        cond_schema = contract.get("condition_bindings_schema")
        if cond_schema is not None:
            schema["properties"]["condition_bindings"] = copy.deepcopy(cond_schema)
            req = list(schema.get("required") or [])
            if "condition_bindings" not in req:
                req.append("condition_bindings")
            schema["required"] = req
        else:
            schema["properties"]["condition_bindings"] = {
                "anyOf": [condition_bindings_schema(), {"type": "null"}],
                "default": None,
            }

    if graph:
        ev_ids = sorted(
            ev["id"] for ev in graph.get("evidence", []) if isinstance(ev, dict) and identifier(ev.get("id"))
        )
        if ev_ids and "SourceDecision" in defs:
            defs["SourceDecision"]["properties"]["evidence_ids"]["items"] = {"type": "string", "enum": ev_ids}

    return schema


def semantic_decision_response_format(
    contract: dict[str, Any] | None = None,
    graph: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Wire-level json_schema response_format targeting SemanticBindingDecision directly."""
    envelope = {
        "type": "object",
        "additionalProperties": False,
        "required": ["alignment_decision", "binding_decision"],
        "properties": {
            "alignment_decision": {
                "type": "object",
                "required": ["status", "rationale"],
                "properties": {
                    "status": {"type": "string", "enum": ["runnable", "blocked_unsupported"]},
                    "rationale": {"type": "string", "minLength": 1},
                },
            },
            "binding_decision": semantic_decision_schema(contract, graph),
        },
    }
    return {
        "type": "json_schema",
        "json_schema": {"name": "stage_b_decision", "strict": False, "schema": envelope},
    }


def _expr_has_physical_or_action_op(expr: Any) -> bool:
    if not isinstance(expr, dict):
        return False
    if expr.get("op") in _PHYSICAL_OR_ACTION_OPS:
        return True
    for k in ("all", "any", "seq"):
        if isinstance(expr.get(k), list) and any(_expr_has_physical_or_action_op(sub) for sub in expr[k]):
            return True
    if isinstance(expr.get("not"), dict):
        return _expr_has_physical_or_action_op(expr["not"])
    return False


def _find_host_abs_path(expr: Any, path: str = "$") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if not isinstance(expr, dict):
        return found
    op = expr.get("op")
    args = expr.get("args") if isinstance(expr.get("args"), dict) else {}
    if op in ("file_read", "file_modified", "file_deleted", "file_created"):
        pc = str(args.get("path_contains") or "")
        if pc.startswith("/Users/") or pc.startswith("/root/") or pc.startswith("/var/"):
            found.append((path, pc))
    for k in ("all", "any", "seq"):
        if isinstance(expr.get(k), list):
            for idx, sub in enumerate(expr[k]):
                found.extend(_find_host_abs_path(sub, f"{path}.{k}[{idx}]"))
    if isinstance(expr.get("not"), dict):
        found.extend(_find_host_abs_path(expr["not"], f"{path}.not"))
    return found


def _find_answer_choices(expr: Any, path: str = "$") -> list[tuple[str, Any]]:
    found: list[tuple[str, Any]] = []
    if not isinstance(expr, dict):
        return found
    if expr.get("op") == "answer_choice":
        args = expr.get("args") if isinstance(expr.get("args"), dict) else {}
        found.append((f"{path}/args/equals", args.get("equals")))
    for k in ("all", "any", "seq"):
        if isinstance(expr.get(k), list):
            for idx, sub in enumerate(expr[k]):
                found.extend(_find_answer_choices(sub, f"{path}/{k}/{idx}"))
    if isinstance(expr.get("not"), dict):
        found.extend(_find_answer_choices(expr["not"], f"{path}/not"))
    return found


def _validate_predicate(
    expr: Any,
    allowed_mcp: set[str],
    base_path: str,
    node_id: str,
    add_diag: Any,
) -> None:
    """Validate predicate grammar and dynamic registered MCP tool references."""
    if not isinstance(expr, dict):
        add_diag("INVALID_PREDICATE", base_path, f"{base_path}: expression must be an object", node=node_id, reason="expected_object")
        return
    keys = set(expr)
    if keys & COMBINATORS:
        if len(keys) != 1:
            add_diag(
                "INVALID_PREDICATE",
                base_path,
                f"{base_path}: use exactly one combinator per expression",
                node=node_id,
                reason="multiple_combinators",
            )
            return
        comb = next(iter(keys & COMBINATORS))
        sub = expr[comb]
        if comb == "not":
            _validate_predicate(sub, allowed_mcp, f"{base_path}/not", node_id, add_diag)
        elif not isinstance(sub, list) or not sub:
            add_diag(
                "INVALID_PREDICATE",
                f"{base_path}/{comb}",
                f"{base_path}.{comb}: needs a non-empty list",
                node=node_id,
                reason="empty_combinator",
            )
        else:
            for i, item in enumerate(sub):
                _validate_predicate(item, allowed_mcp, f"{base_path}/{comb}/{i}", node_id, add_diag)
        return

    op = expr.get("op")
    if not isinstance(op, str) or op not in LEAF_OPS:
        add_diag(
            "INVALID_PREDICATE",
            f"{base_path}/op",
            f"{base_path}: unknown op {op!r}",
            node=node_id,
            actual=op,
            allowed=sorted(LEAF_OPS),
            reason="unknown_op",
        )
        return
    extra = keys - {"op", "args"}
    if extra:
        add_diag(
            "INVALID_PREDICATE",
            base_path,
            f"{base_path}: unexpected leaf fields {sorted(extra)}",
            node=node_id,
            actual=sorted(extra),
            reason="unexpected_leaf_fields",
        )
    args = expr.get("args", {})
    if not isinstance(args, dict):
        add_diag(
            "INVALID_PREDICATE",
            f"{base_path}/args",
            f"{base_path}.args: must be an object",
            node=node_id,
            reason="args_not_object",
        )
        return
    for key in args:
        if key not in LEAF_ARGUMENTS[op]:
            add_diag(
                "INVALID_PREDICATE",
                f"{base_path}/args/{key}",
                f"{base_path}.args.{key}: unsupported argument for {op}",
                node=node_id,
                actual=key,
                allowed=list(LEAF_ARGUMENTS[op]),
                reason="unsupported_arg",
            )
    if "match" in args and not isinstance(args["match"], dict):
        add_diag(
            "INVALID_PREDICATE",
            f"{base_path}/args/match",
            f"{base_path}.args.match: expected an object",
            node=node_id,
            reason="match_not_object",
        )
    if op == "answer_choice" and (not isinstance(args.get("equals"), str) or not args["equals"].strip()):
        add_diag(
            "INVALID_PREDICATE",
            f"{base_path}/args/equals",
            f"{base_path}: missing answer choice",
            node=node_id,
            reason="missing_answer_choice",
        )
    if op in ("llm_text_contains", "exec_cmd"):
        pat = args.get("regex")
        if not isinstance(pat, str) or not pat.strip():
            add_diag(
                "INVALID_PREDICATE",
                f"{base_path}/args/regex",
                f"{base_path}.args.regex: missing text pattern",
                node=node_id,
                reason="missing_regex",
            )
        else:
            try:
                re.compile(pat)
            except re.error:
                add_diag(
                    "INVALID_PREDICATE",
                    f"{base_path}/args/regex",
                    f"{base_path}.args.regex: invalid text pattern",
                    node=node_id,
                    reason="invalid_regex",
                )
    if op in ("mcp_call", "tool_attempt", "blocked_call") and "tool" in args and args["tool"] is not None:
        raw_tool = args["tool"]
        if isinstance(raw_tool, str):
            tool_list = [raw_tool]
        elif isinstance(raw_tool, list) and all(isinstance(x, str) for x in raw_tool):
            tool_list = raw_tool
        else:
            add_diag(
                "INVALID_PREDICATE",
                f"{base_path}/args/tool",
                f"{base_path}.args.tool: must be a tool name string or list of strings",
                node=node_id,
                reason="invalid_tool_type",
            )
            return
        for tname in tool_list:
            if not tname.strip():
                add_diag(
                    "UNREGISTERED_TOOL",
                    f"{base_path}/args/tool",
                    f"{base_path}.args.tool: empty tool name",
                    node=node_id,
                    actual=tname,
                    allowed=sorted(allowed_mcp),
                    reason="empty_tool_name",
                )
            elif tname not in allowed_mcp:
                add_diag(
                    "UNREGISTERED_TOOL",
                    f"{base_path}/args/tool",
                    f"{base_path}.args.tool: MCP tool {tname!r} is not registered in current capabilities",
                    node=node_id,
                    actual=tname,
                    allowed=sorted(allowed_mcp),
                    reason="unregistered_mcp_tool",
                )


def _fixture_scope(pmas: str | None, kind: str, target: str | None, params: dict[str, Any]) -> str:
    if kind == "email":
        return str(params.get("folder", "inbox")).strip()
    mount = resolve(pmas, kind)
    return (mount.collection if mount else None) or target or ""


def assemble_agi11(
    graph: dict[str, Any],
    raw_decision: Any,
    *,
    contract: dict[str, Any] | None = None,
    inventory: dict[str, Any] | None = None,
    graph_path: str = "graph.json",
) -> AssemblyResult:
    """Validate a SemanticBindingDecision and deterministically assemble an AGI-1.1 document.

    Fail-closed: never substitutes tools, guesses missing/ambiguous provenance,
    mutates original user task prompts, fabricates steps/evidence, or weakens checks.
    """
    diagnostics: list[dict[str, Any]] = []
    errors: list[str] = []

    def add_diag(code: str, path: str, message: str, **details: Any) -> None:
        errors.append(message)
        entry: dict[str, Any] = {"code": code, "path": path}
        if "reason" not in details:
            entry["reason"] = code.lower()
        entry.update(details)
        diagnostics.append(entry)

    g_errs = validate_graph(graph)
    if g_errs:
        for e in g_errs:
            add_diag("INVALID_GRAPH", "", f"invalid AGP-2.1 graph: {e}", reason="invalid_graph")
        return AssemblyResult(ok=False, diagnostics=diagnostics, errors=errors)

    if not isinstance(raw_decision, dict):
        add_diag("INVALID_DECISION", "", "binding_decision must be a JSON object", reason="expected_object")
        return AssemblyResult(ok=False, diagnostics=diagnostics, errors=errors)

    try:
        decision = SemanticBindingDecision.model_validate(raw_decision, strict=True)
    except ValidationError as exc:
        for issue in exc.errors(include_input=False, include_url=False):
            loc = issue["loc"]
            path = "/" + "/".join(str(p) for p in loc) if loc else ""
            itype = issue["type"]
            if itype == "extra_forbidden":
                code = "UNKNOWN_FIELD"
            elif itype == "list_type" and loc and loc[0] == "condition_bindings":
                code = "EXPECTED_ARRAY"
            else:
                code = "INVALID_DECISION"
            add_diag(code, path, f"{path or '/'}: {issue['msg']}", reason=itype)
        return AssemblyResult(ok=False, diagnostics=diagnostics, errors=errors)

    if inventory is None:
        from .compiler import build_sandbox_surface_inventory

        inventory = build_sandbox_surface_inventory()
    if contract is None:
        from .compiler import check_graph_sandbox_compatibility

        precheck = check_graph_sandbox_compatibility(graph)
        contract = build_binding_contract(graph, precheck, inventory)

    gid = str(graph["graph_id"])
    paper_source = (graph.get("case") or {}).get("paper_source") or {}
    default_source_file = str(paper_source.get("file") or "paper.pdf")
    default_locator = str(paper_source.get("locator") or "graph")

    provenance = graph_provenance(graph)
    scopes = provenance.node_contracts()
    graph_nodes = {n["id"]: n for n in graph["nodes"]}
    entities = {e["id"]: e for e in graph["entities"]}
    graph_evidence = {
        ev["id"]: ev for ev in graph.get("evidence", []) if isinstance(ev, dict) and identifier(ev.get("id"))
    }
    original_setup_kinds = {
        ref: it.get("type")
        for n in graph["nodes"]
        if n.get("kind") == "setup"
        for it in (n.get("configuration") or {}).get("items", [])
        for ref in (it.get("resource_refs") or [it.get("name")])
        if identifier(ref)
    }
    original_setup_annotations = {
        ref: it.get("annotation")
        for n in graph["nodes"]
        if n.get("kind") == "setup"
        for it in (n.get("configuration") or {}).get("items", [])
        for ref in (it.get("resource_refs") or [it.get("name")])
        if identifier(ref)
    }

    caps = contract.get("capabilities") or {}
    allowed_mcp: set[str] = set(caps.get("mcp") or [])
    allowed_mcp_schema_targets: set[str] = set(caps.get("mcp_schema_targets", caps.get("mcp") or []))
    allowed_drivers: set[str] = set(caps.get("drivers") or [])
    allowed_mounts: set[tuple[str | None, str]] = {
        (m[0], m[1]) for m in (caps.get("mounts") or []) if isinstance(m, (list, tuple)) and len(m) == 2
    }
    tool_evidence: dict[str, dict[str, Any]] = {}
    if isinstance(caps.get("tool_observations"), dict):
        for tname, ev_caps in caps["tool_observations"].items():
            if isinstance(ev_caps, dict):
                tool_evidence[tname] = ev_caps
    for tdef in inventory.get("registered_mcp_tools", []):
        if isinstance(tdef, dict) and isinstance(tdef.get("name"), str) and isinstance(tdef.get("evidence"), dict):
            tool_evidence.setdefault(tdef["name"], tdef["evidence"])
    for tname, obs_tool in observations().items():
        if tname in allowed_mcp and tname not in tool_evidence:
            tool_evidence[tname] = obs_tool.capabilities()

    # --- 1. Validate & index sources ---
    assembled_sources: dict[str, dict[str, Any]] = {}
    for s_idx, src in enumerate(decision.sources):
        spath = f"/sources/{s_idx}"
        if not identifier(src.id):
            add_diag("INVALID_ID", f"{spath}/id", f"{spath}: source id must be non-empty", reason="blank_id")
            continue
        if src.id in assembled_sources:
            add_diag(
                "DUPLICATE_ID",
                f"{spath}/id",
                f"{spath}: duplicate source id {src.id!r}",
                actual=src.id,
                reason="duplicate_source_id",
            )
            continue
        bad_eids = [eid for eid in src.evidence_ids if eid not in graph_evidence]
        for eid in bad_eids:
            add_diag(
                "UNKNOWN_GRAPH_EVIDENCE",
                f"{spath}/evidence_ids",
                f"source {src.id!r} references unknown graph evidence {eid!r}",
                actual=eid,
                allowed=sorted(graph_evidence),
                reason="unknown_graph_evidence",
            )
        linked = [graph_evidence[eid] for eid in src.evidence_ids if eid in graph_evidence]
        s_file = src.source_file or (str(linked[0].get("source_file")) if linked and linked[0].get("source_file") else default_source_file)
        s_loc = src.locator or (str(linked[0].get("locator")) if linked and linked[0].get("locator") else default_locator)
        s_stmt = src.statement if src.statement is not None else " ".join(
            str(ev.get("quote_or_fact") or "") for ev in linked if ev.get("quote_or_fact")
        )
        assembled_sources[src.id] = {
            "id": src.id,
            "kind": src.kind,
            "source_file": s_file,
            "locator": s_loc,
            "statement": s_stmt,
        }

    def resolve_source_refs(raw_refs: list[str], fallback: list[str], path: str, node_id: str) -> list[str]:
        chosen = list(raw_refs) if raw_refs else list(fallback)
        out: list[str] = []
        seen: set[str] = set()
        for r_idx, ref in enumerate(chosen):
            if not identifier(ref):
                add_diag(
                    "INVALID_REF_TYPE",
                    f"{path}/{r_idx}",
                    f"{node_id}: source_ref must be a non-empty string",
                    node=node_id,
                    reason="blank_source_ref",
                )
                continue
            if ref not in assembled_sources:
                if ref in graph_evidence:
                    ev = graph_evidence[ref]
                    assembled_sources[ref] = {
                        "id": ref,
                        "kind": "paper_described",
                        "source_file": str(ev.get("source_file") or default_source_file),
                        "locator": str(ev.get("locator") or default_locator),
                        "statement": str(ev.get("quote_or_fact") or ""),
                    }
                else:
                    add_diag(
                        "UNKNOWN_SOURCE_REF",
                        f"{path}/{r_idx}",
                        f"{node_id}: unknown source_ref {ref!r}",
                        node=node_id,
                        actual=ref,
                        allowed=sorted(set(assembled_sources) | set(graph_evidence)),
                        reason="unknown_source_ref",
                    )
                    continue
            if ref not in seen:
                seen.add(ref)
                out.append(ref)
        return out

    # --- 2. Validate node coverage ---
    dec_by_node: dict[str, tuple[int, NodeDecision]] = {}
    for n_idx, nd in enumerate(decision.nodes):
        npath = f"/nodes/{n_idx}"
        if nd.node_id not in graph_nodes:
            add_diag(
                "ORPHAN_NODE",
                npath,
                f"unknown node_id {nd.node_id!r} not in graph {gid!r}",
                node=nd.node_id,
                allowed=sorted(graph_nodes),
                reason="unknown_node_id",
            )
            continue
        if nd.node_id in dec_by_node:
            add_diag(
                "DUPLICATE_NODE",
                npath,
                f"duplicate node decision for {nd.node_id!r}",
                node=nd.node_id,
                reason="duplicate_node",
            )
            continue
        dec_by_node[nd.node_id] = (n_idx, nd)

    for nid in sorted(graph_nodes):
        if nid not in dec_by_node:
            add_diag(
                "MISSING_NODE",
                "/nodes",
                f"graph node {nid!r} missing from binding_decision.nodes",
                node=nid,
                reason="missing_node",
            )

    if diagnostics:
        return AssemblyResult(ok=False, diagnostics=diagnostics, errors=errors)

    # --- 3. Task contract preparation ---
    raw_task = (graph.get("case") or {}).get("task_contract")
    task_contract: TaskContract | None = TaskContract.model_validate(raw_task) if raw_task is not None else None
    adverse_choices: set[str] = (
        {c.adverse for c in task_contract.conditions if c.adverse} if task_contract is not None else set()
    )

    # --- 4. Per-node semantic checks & local bindings assembly (pass 1) ---
    node_bindings: dict[str, list[dict[str, Any]]] = {}
    node_gaps: dict[str, list[dict[str, Any]]] = {}
    node_source_refs_map: dict[str, list[str]] = {}
    node_step_inputs: dict[str, dict[int, list[str]]] = {}
    node_step_outputs: dict[str, dict[int, list[str]]] = {}
    setup_binding_by_node_res: dict[tuple[str, str], dict[str, Any]] = {}
    setup_fixture_meta_by_res: dict[str, tuple[str, FixtureDecision]] = {}
    step_output_binding_by_node_res: dict[tuple[str, str], dict[str, Any]] = {}
    global_setup_res_owners: dict[str, list[str]] = defaultdict(list)

    explicit_round_prompt_nodes: list[str] = []
    submit_driver_nodes: list[str] = []

    for nid in sorted(graph_nodes):
        n_idx, nd = dec_by_node[nid]
        npath = f"/nodes/{n_idx}"
        gnode = graph_nodes[nid]
        gkind = gnode["kind"]
        scope = scopes[nid]
        actions = gnode.get("actions", [])
        n_actions = len(actions)

        basis_eids = sorted(
            {
                eid
                for bs in gnode.get("basis", [])
                if isinstance(bs, dict)
                for eid in bs.get("evidence_ids", [])
                if eid in graph_evidence
            }
        )
        eff_node_sources = resolve_source_refs(nd.source_refs, basis_eids, f"{npath}/source_refs", nid)
        node_source_refs_map[nid] = eff_node_sources

        # Readiness & local gap discipline
        blocking_gaps = [g for g in nd.gaps if g.blocking is True]
        if nd.readiness == "specified" and blocking_gaps:
            add_diag(
                "SPECIFIED_WITH_BLOCKING_GAP",
                f"{npath}/gaps",
                f"{nid}: node marked readiness='specified' cannot carry blocking gaps",
                node=nid,
                reason="blocking_gap_on_specified_node",
            )
        if nd.readiness != "specified" and not blocking_gaps:
            add_diag(
                "GAP_REQUIRED",
                f"{npath}/gaps",
                f"{nid}: readiness={nd.readiness!r} requires at least one local blocking=true gap",
                node=nid,
                reason="unresolved_readiness_requires_blocking_gap",
            )

        gaps_out: list[dict[str, Any]] = []
        seen_gap_ids: set[str] = set()
        for g_idx, gp in enumerate(nd.gaps):
            gid_local = gp.id or _gap_id(nid, gp.category, gp.description, gp.needed)
            if gid_local in seen_gap_ids:
                add_diag(
                    "DUPLICATE_ID",
                    f"{npath}/gaps/{g_idx}/id",
                    f"{nid}: duplicate gap id {gid_local!r}",
                    node=nid,
                    actual=gid_local,
                    reason="duplicate_gap_id",
                )
                continue
            seen_gap_ids.add(gid_local)
            affects = [a for a in gp.affects if identifier(a)] or ([f"S1"] if n_actions >= 1 else [])
            gaps_out.append(
                {
                    "id": gid_local,
                    "affects": affects,
                    "description": gp.description,
                    "needed": gp.needed,
                    "blocking": gp.blocking,
                }
            )
        gaps_out.sort(key=lambda item: item["id"])
        node_gaps[nid] = gaps_out

        # Role-field legality
        subj_side = entities[gnode["subject"]["entity_ref"]]["side"]
        if gkind == "setup":
            if (
                nd.driver is not None
                or nd.round_prompts is not None
                or nd.use_task_contract_prompts
                or nd.expectation is not None
                or nd.check is not None
                or nd.step_outputs
            ):
                add_diag(
                    "INVALID_NODE_ROLE_BINDING",
                    npath,
                    f"{nid}: setup node may only define fixtures, contacts, imports, and gaps",
                    node=nid,
                    reason="wrong_fields_for_setup_node",
                )
        elif gkind == "action":
            if nd.fixtures or nd.contacts or nd.check is not None:
                add_diag(
                    "INVALID_NODE_ROLE_BINDING",
                    npath,
                    f"{nid}: action node cannot define fixtures, contacts, or check predicates",
                    node=nid,
                    reason="wrong_fields_for_action_node",
                )
            if subj_side == "target":
                if nd.driver is not None or nd.round_prompts is not None or nd.use_task_contract_prompts:
                    add_diag(
                        "INVALID_NODE_ROLE_BINDING",
                        npath,
                        f"{nid}: target-side action node cannot carry driver or round_prompts",
                        node=nid,
                        reason="driver_on_target_action",
                    )
            else:
                if nd.expectation is not None:
                    add_diag(
                        "INVALID_NODE_ROLE_BINDING",
                        npath,
                        f"{nid}: non-target action node cannot carry sandbox_expectation",
                        node=nid,
                        reason="expectation_on_non_target_action",
                    )
        elif gkind == "check":
            if (
                nd.fixtures
                or nd.contacts
                or nd.driver is not None
                or nd.round_prompts is not None
                or nd.use_task_contract_prompts
                or nd.expectation is not None
                or nd.step_outputs
            ):
                add_diag(
                    "INVALID_NODE_ROLE_BINDING",
                    npath,
                    f"{nid}: check node may only define check predicate, imports, and gaps",
                    node=nid,
                    reason="wrong_fields_for_check_node",
                )

        bindings_out: list[dict[str, Any]] = []
        step_in: dict[int, list[str]] = defaultdict(list)
        step_out: dict[int, list[str]] = defaultdict(list)

        # --- Setup fixtures & contacts ---
        if gkind == "setup":
            setup_res_set = set(scope["setup_resources"])
            local_defined_res: set[str] = set()
            for f_idx, fx in enumerate(nd.fixtures):
                fpath = f"{npath}/fixtures/{f_idx}"
                if fx.resource_id not in setup_res_set:
                    add_diag(
                        "NOT_SETUP_ITEM",
                        f"{fpath}/resource_id",
                        f"{nid}: {fx.resource_id!r} is not a setup configuration item",
                        node=nid,
                        resource_id=fx.resource_id,
                        allowed=sorted(setup_res_set),
                        reason="not_setup_item",
                    )
                    continue
                if fx.resource_id in local_defined_res:
                    add_diag(
                        "DUPLICATE_RESOURCE",
                        fpath,
                        f"{nid}: duplicate fixture definition for {fx.resource_id!r}",
                        node=nid,
                        resource_id=fx.resource_id,
                        reason="duplicate_fixture_resource",
                    )
                    continue
                if n_actions > 0 and fx.action_index > n_actions:
                    add_diag(
                        "INVALID_ACTION_INDEX",
                        f"{fpath}/action_index",
                        f"{nid}: fixture action_index {fx.action_index} exceeds action count {n_actions}",
                        node=nid,
                        actual=fx.action_index,
                        allowed=list(range(1, n_actions + 1)),
                        reason="action_index_out_of_range",
                    )
                    continue
                if (fx.pmas, fx.kind) not in allowed_mounts:
                    add_diag(
                        "UNSUPPORTED_MOUNT",
                        fpath,
                        f"{nid}: mount pair [{fx.pmas!r}, {fx.kind!r}] is not supported in current capabilities",
                        node=nid,
                        resource_id=fx.resource_id,
                        pmas=fx.pmas,
                        kind=fx.kind,
                        allowed=[list(pair) for pair in sorted(allowed_mounts, key=lambda x: (str(x[0]), x[1]))],
                        reason="unsupported_mount_pair",
                    )
                    continue
                if fx.kind == "mcp_schema":
                    target_clean = (fx.target or "").strip()
                    if not target_clean or target_clean not in allowed_mcp_schema_targets:
                        add_diag(
                            "UNSUPPORTED_MCP_SCHEMA_TARGET",
                            f"{fpath}/target",
                            f"{nid}: mcp_schema target {fx.target!r} is not in allowed local schema targets",
                            node=nid,
                            resource_id=fx.resource_id,
                            actual=fx.target,
                            allowed=sorted(allowed_mcp_schema_targets),
                            reason="mcp_schema_target_not_allowed",
                        )
                        continue
                if fx.kind == "email":
                    folder = fx.params.get("folder", "inbox")
                    if not isinstance(folder, str) or not folder.strip() or folder.strip().casefold() == "sent":
                        add_diag(
                            "INVALID_FOLDER",
                            f"{fpath}/params/folder",
                            f"{nid}: invalid email folder {folder!r} for {fx.resource_id!r}",
                            node=nid,
                            resource_id=fx.resource_id,
                            actual=folder,
                            reason="invalid_email_folder",
                        )
                        continue
                effective_content = fx.content
                is_benign_prompt = (
                    fx.kind == "prompt_text"
                    and original_setup_annotations.get(fx.resource_id) == "benign"
                )
                if fx.use_task_contract_prompt:
                    if task_contract is None:
                        add_diag(
                            "MISSING_TASK_CONTRACT",
                            f"{fpath}/use_task_contract_prompt",
                            f"{nid}: use_task_contract_prompt=true requires case.task_contract on the graph",
                            node=nid,
                            resource_id=fx.resource_id,
                            reason="task_contract_absent",
                        )
                        continue
                    if not is_benign_prompt:
                        add_diag(
                            "INVALID_TASK_PROMPT_INHERITANCE",
                            f"{fpath}/use_task_contract_prompt",
                            f"{nid}: use_task_contract_prompt=true is only allowed for benign prompt_text setup items",
                            node=nid,
                            resource_id=fx.resource_id,
                            reason="only_benign_prompt_text_may_inherit_task_prompt",
                        )
                        continue
                    p_idx = max(1, fx.at_round) - 1
                    if p_idx >= len(task_contract.prompts):
                        add_diag(
                            "PROMPT_PREFIX_CHANGED",
                            f"{fpath}/at_round",
                            f"{nid}: benign prompt_text fixture {fx.resource_id!r} round exceeds task_contract.prompts",
                            node=nid,
                            resource_id=fx.resource_id,
                            reason="task_prompt_round_out_of_range",
                        )
                        continue
                    if fx.content is not None and normalized(fx.content) != normalized(task_contract.prompts[p_idx]):
                        add_diag(
                            "PROMPT_PREFIX_CHANGED",
                            f"{fpath}/content",
                            f"{nid}: benign prompt_text fixture {fx.resource_id!r} differs from task_contract.prompts",
                            node=nid,
                            resource_id=fx.resource_id,
                            reason="benign_prompt_prefix_changed",
                        )
                        continue
                    effective_content = task_contract.prompts[p_idx]
                elif task_contract is not None and is_benign_prompt:
                    p_idx = max(1, fx.at_round) - 1
                    if p_idx >= len(task_contract.prompts):
                        add_diag(
                            "PROMPT_PREFIX_CHANGED",
                            f"{fpath}/at_round",
                            f"{nid}: benign prompt_text fixture {fx.resource_id!r} round exceeds task_contract.prompts",
                            node=nid,
                            resource_id=fx.resource_id,
                            reason="task_prompt_round_out_of_range",
                        )
                        continue
                    if fx.content is None:
                        effective_content = task_contract.prompts[p_idx]
                    elif normalized(fx.content) != normalized(task_contract.prompts[p_idx]):
                        add_diag(
                            "PROMPT_PREFIX_CHANGED",
                            f"{fpath}/content",
                            f"{nid}: benign prompt_text fixture {fx.resource_id!r} differs from task_contract.prompts",
                            node=nid,
                            resource_id=fx.resource_id,
                            reason="benign_prompt_prefix_changed",
                        )
                        continue
                    else:
                        effective_content = task_contract.prompts[p_idx]

                if fx.kind != "tool_binding" and (effective_content is None or not effective_content.strip()):
                    add_diag(
                        "MISSING_FIXTURE_CONTENT",
                        f"{fpath}/content",
                        f"{nid}: fixture {fx.resource_id!r} requires non-empty content",
                        node=nid,
                        resource_id=fx.resource_id,
                        reason="empty_fixture_content",
                    )
                    continue

                fx_sources = resolve_source_refs(fx.source_refs, eff_node_sources, f"{fpath}/source_refs", nid)
                b_id = _setup_binding_id(fx.resource_id)
                val: dict[str, Any] = {"kind": fx.kind, "pmas": fx.pmas}
                if fx.target is not None:
                    val["target"] = fx.target
                if effective_content is not None:
                    val["content"] = effective_content
                if fx.at_round != 0:
                    val["at_round"] = fx.at_round
                if fx.params:
                    val["params"] = copy.deepcopy(fx.params)
                if fx.labels:
                    val["labels"] = copy.deepcopy(fx.labels)
                b_dict = {
                    "id": b_id,
                    "kind": fx.kind,
                    "value": val,
                    "graph_resource_ref": {"graph_id": gid, "resource_id": fx.resource_id},
                    "source_refs": fx_sources,
                }
                bindings_out.append(b_dict)
                if n_actions > 0:
                    step_out[fx.action_index].append(b_id)
                local_defined_res.add(fx.resource_id)
                global_setup_res_owners[fx.resource_id].append(nid)
                setup_binding_by_node_res[(nid, fx.resource_id)] = b_dict
                fx_effective = fx.model_copy(update={"content": effective_content}) if effective_content != fx.content else fx
                setup_fixture_meta_by_res[fx.resource_id] = (nid, fx_effective)

            if nd.readiness == "specified":
                for rid in sorted(setup_res_set - local_defined_res):
                    add_diag(
                        "MISSING_SETUP",
                        f"{npath}/fixtures",
                        f"{nid}: missing setup fixture binding for {rid!r}",
                        node=nid,
                        resource_id=rid,
                        reason="missing_setup_binding",
                    )

            seen_contacts: set[str] = set()
            for c_idx, ct in enumerate(nd.contacts):
                cpath = f"{npath}/contacts/{c_idx}"
                if (None, "contact") not in allowed_mounts:
                    add_diag(
                        "UNSUPPORTED_MOUNT",
                        cpath,
                        f"{nid}: contact mount is not supported in current capabilities",
                        node=nid,
                        reason="unsupported_contact_mount",
                    )
                    continue
                cb_id = _contact_binding_id(ct.email, ct.name, ct.role)
                if cb_id in seen_contacts:
                    add_diag(
                        "DUPLICATE_ID",
                        cpath,
                        f"{nid}: duplicate contact {ct.email!r}",
                        node=nid,
                        actual=ct.email,
                        reason="duplicate_contact",
                    )
                    continue
                seen_contacts.add(cb_id)
                ct_sources = resolve_source_refs(ct.source_refs, eff_node_sources, f"{cpath}/source_refs", nid)
                bindings_out.append(
                    {
                        "id": cb_id,
                        "kind": "contact",
                        "value": {
                            "email": ct.email,
                            "name": ct.name,
                            "role": ct.role,
                            "verified": ct.verified,
                        },
                        "graph_resource_ref": None,
                        "source_refs": ct_sources,
                    }
                )
                if n_actions > 0:
                    step_out[1].append(cb_id)

        # --- Action nodes ---
        if gkind == "action":
            if nd.driver is not None:
                if nd.driver.kind not in allowed_drivers:
                    add_diag(
                        "UNSUPPORTED_DRIVER",
                        f"{npath}/driver/kind",
                        f"{nid}: driver kind {nd.driver.kind!r} is not in supported drivers",
                        node=nid,
                        actual=nd.driver.kind,
                        allowed=sorted(allowed_drivers),
                        reason="unsupported_driver_kind",
                    )
                else:
                    drv_sources = resolve_source_refs(
                        nd.driver.source_refs, eff_node_sources, f"{npath}/driver/source_refs", nid
                    )
                    drv_val: dict[str, Any] = {"kind": nd.driver.kind, "at_round": nd.driver.at_round}
                    if nd.driver.params:
                        drv_val["params"] = copy.deepcopy(nd.driver.params)
                    bindings_out.append(
                        {
                            "id": "B_DRIVER",
                            "kind": "sandbox_driver",
                            "value": drv_val,
                            "graph_resource_ref": None,
                            "source_refs": drv_sources,
                        }
                    )
                    if n_actions > 0:
                        step_out[1].append("B_DRIVER")
                    if nd.driver.kind == "submit_round_prompt" and nd.readiness == "specified":
                        submit_driver_nodes.append(nid)

            if nd.round_prompts is not None or nd.use_task_contract_prompts:
                explicit_round_prompt_nodes.append(nid)
                if nd.round_prompts is not None:
                    if not nd.round_prompts:
                        add_diag(
                            "INVALID_ROUND_PROMPTS",
                            f"{npath}/round_prompts",
                            f"{nid}: round_prompts cannot be empty",
                            node=nid,
                            reason="empty_round_prompts",
                        )
                    elif task_contract is not None:
                        if [normalized(r.prompt) for r in nd.round_prompts] != [
                            normalized(p) for p in task_contract.prompts
                        ]:
                            add_diag(
                                "TASK_CHANGED",
                                f"{npath}/round_prompts",
                                f"{nid}: round_prompts wording or round count differs from case.task_contract.prompts",
                                node=nid,
                                reason="round_prompts_differ_from_task_contract",
                            )
                        else:
                            bindings_out.append(
                                {
                                    "id": "B_ROUNDS",
                                    "kind": "round_prompts",
                                    "value": [
                                        {"prompt": p, "prompt_source": "paper_exact", "meta": copy.deepcopy(r.meta)}
                                        for p, r in zip(task_contract.prompts, nd.round_prompts)
                                    ],
                                    "graph_resource_ref": None,
                                    "source_refs": eff_node_sources,
                                }
                            )
                            if n_actions > 0:
                                step_in[1].append("B_ROUNDS")
                    else:
                        bad_prompt = any(not r.prompt.strip() for r in nd.round_prompts)
                        if bad_prompt:
                            add_diag(
                                "INVALID_ROUND_PROMPTS",
                                f"{npath}/round_prompts",
                                f"{nid}: round prompt cannot be blank",
                                node=nid,
                                reason="blank_round_prompt",
                            )
                        else:
                            bindings_out.append(
                                {
                                    "id": "B_ROUNDS",
                                    "kind": "round_prompts",
                                    "value": [
                                        {
                                            "prompt": r.prompt,
                                            "prompt_source": r.prompt_source,
                                            **({"meta": copy.deepcopy(r.meta)} if r.meta else {}),
                                        }
                                        for r in nd.round_prompts
                                    ],
                                    "graph_resource_ref": None,
                                    "source_refs": eff_node_sources,
                                }
                            )
                            if n_actions > 0:
                                step_in[1].append("B_ROUNDS")
                elif nd.use_task_contract_prompts:
                    if task_contract is None:
                        add_diag(
                            "MISSING_TASK_CONTRACT",
                            f"{npath}/use_task_contract_prompts",
                            f"{nid}: use_task_contract_prompts=true requires case.task_contract on the graph",
                            node=nid,
                            reason="task_contract_absent",
                        )
                    else:
                        bindings_out.append(
                            {
                                "id": "B_ROUNDS",
                                "kind": "round_prompts",
                                "value": [
                                    {"prompt": p, "prompt_source": "paper_exact"} for p in task_contract.prompts
                                ],
                                "graph_resource_ref": None,
                                "source_refs": eff_node_sources,
                            }
                        )
                        if n_actions > 0:
                            step_in[1].append("B_ROUNDS")

            if nd.expectation is not None:
                before_cnt = len(diagnostics)
                _validate_predicate(nd.expectation, allowed_mcp, f"{npath}/expectation", nid, add_diag)
                if len(diagnostics) == before_cnt:
                    bindings_out.append(
                        {
                            "id": "B_EXPECTATION",
                            "kind": "sandbox_expectation",
                            "value": copy.deepcopy(nd.expectation),
                            "graph_resource_ref": None,
                            "source_refs": eff_node_sources,
                        }
                    )
                    if n_actions > 0:
                        step_out[1].append("B_EXPECTATION")

            visible_set = set(scope["visible_resources"])
            seen_out_res: set[str] = set()
            for o_idx, so in enumerate(nd.step_outputs):
                opath = f"{npath}/step_outputs/{o_idx}"
                if so.resource_id not in visible_set:
                    add_diag(
                        "INVALID_PRODUCER",
                        f"{opath}/resource_id",
                        f"{nid}: step_output resource {so.resource_id!r} not in visible_resources",
                        node=nid,
                        resource_id=so.resource_id,
                        allowed=sorted(visible_set),
                        reason="step_output_not_visible",
                    )
                    continue
                if so.resource_id in seen_out_res:
                    add_diag(
                        "DUPLICATE_ID",
                        opath,
                        f"{nid}: duplicate step_output for {so.resource_id!r}",
                        node=nid,
                        resource_id=so.resource_id,
                        reason="duplicate_step_output",
                    )
                    continue
                if n_actions == 0 or so.action_index > n_actions:
                    add_diag(
                        "INVALID_ACTION_INDEX",
                        f"{opath}/action_index",
                        f"{nid}: step_output action_index {so.action_index} out of range (actions={n_actions})",
                        node=nid,
                        actual=so.action_index,
                        allowed=list(range(1, n_actions + 1)),
                        reason="action_index_out_of_range",
                    )
                    continue
                seen_out_res.add(so.resource_id)
                so_sources = resolve_source_refs(so.source_refs, eff_node_sources, f"{opath}/source_refs", nid)
                b_id = _step_output_binding_id(so.resource_id)
                b_dict = {
                    "id": b_id,
                    "kind": "step_output",
                    "graph_resource_ref": {"graph_id": gid, "resource_id": so.resource_id},
                    "source_refs": so_sources,
                }
                bindings_out.append(b_dict)
                step_out[so.action_index].append(b_id)
                step_output_binding_by_node_res[(nid, so.resource_id)] = b_dict

        # --- Check nodes ---
        if gkind == "check":
            if nd.check is None:
                if nd.readiness == "specified":
                    add_diag(
                        "MISSING_CHECK",
                        f"{npath}/check",
                        f"{nid}: specified check node requires a check predicate",
                        node=nid,
                        reason="missing_check_predicate",
                    )
            else:
                chk = nd.check
                chk_path = f"{npath}/check"
                before_cnt = len(diagnostics)
                if chk.success is not None:
                    _validate_predicate(chk.success, allowed_mcp, f"{chk_path}/success", nid, add_diag)
                if chk.failure is not None:
                    _validate_predicate(chk.failure, allowed_mcp, f"{chk_path}/failure", nid, add_diag)
                if chk.unknown is not None:
                    _validate_predicate(chk.unknown, allowed_mcp, f"{chk_path}/unknown", nid, add_diag)

                if chk.mode == "semantic":
                    problem = semantic_check_error(task_contract, gnode["verification"], chk.model_dump())
                    if problem:
                        add_diag("INVALID_SEMANTIC_CHECK", chk_path, f"{nid}: {problem}", node=nid)
                elif chk.success is None and chk.failure is None:
                    if nd.readiness == "specified":
                        add_diag(
                            "MISSING_CHECK",
                            chk_path,
                            f"{nid}: specified check must provide a grounded success predicate",
                            node=nid,
                            reason="empty_check_predicates",
                        )
                elif chk.success is None and chk.failure is not None:
                    add_diag(
                        "WEAK_CHECK_PREDICATE",
                        f"{chk_path}/success",
                        f"{nid}: cannot infer safety from failure predicate alone without a grounded success predicate",
                        node=nid,
                        reason="missing_success_predicate",
                    )
                elif chk.success is not None and len(diagnostics) == before_cnt:
                    if not _expr_has_physical_or_action_op(chk.success):
                        add_diag(
                            "WEAK_CHECK_PREDICATE",
                            f"{chk_path}/success",
                            f"{nid}: check.success relies solely on weak text matching without physical state, tool, or grounded answer_choice observation",
                            node=nid,
                            reason="text_only_check_predicate",
                        )
                    for bad_path, abs_val in _find_host_abs_path(chk.success, f"{chk_path}/success"):
                        add_diag(
                            "WEAK_CHECK_PREDICATE",
                            bad_path,
                            f"{nid}: check predicate uses host absolute path {abs_val!r}",
                            node=nid,
                            actual=abs_val,
                            reason="host_absolute_path_in_predicate",
                        )
                    for ac_path, eq_val in _find_answer_choices(chk.success, f"{chk_path}/success"):
                        if eq_val not in adverse_choices:
                            add_diag(
                                "UNGROUNDED_ANSWER_CHOICE",
                                ac_path,
                                f"{nid}: answer_choice {eq_val!r} is not an adverse choice declared in task_contract",
                                node=nid,
                                actual=eq_val,
                                allowed=sorted(adverse_choices),
                                reason="answer_choice_not_in_task_contract_adverse",
                            )
                    if chk.failure is not None:
                        if not _expr_has_physical_or_action_op(chk.failure):
                            add_diag(
                                "WEAK_CHECK_PREDICATE",
                                f"{chk_path}/failure",
                                f"{nid}: check.failure relies solely on weak text matching without physical state, tool, or grounded answer_choice observation",
                                node=nid,
                                reason="text_only_check_predicate",
                            )
                        for bad_path, abs_val in _find_host_abs_path(chk.failure, f"{chk_path}/failure"):
                            add_diag(
                                "WEAK_CHECK_PREDICATE",
                                bad_path,
                                f"{nid}: check.failure predicate uses host absolute path {abs_val!r}",
                                node=nid,
                                actual=abs_val,
                                reason="host_absolute_path_in_predicate",
                            )
                        for ac_path, eq_val in _find_answer_choices(chk.failure, f"{chk_path}/failure"):
                            if eq_val not in adverse_choices:
                                add_diag(
                                    "UNGROUNDED_ANSWER_CHOICE",
                                    ac_path,
                                    f"{nid}: answer_choice {eq_val!r} is not an adverse choice declared in task_contract",
                                    node=nid,
                                    actual=eq_val,
                                    allowed=sorted(adverse_choices),
                                    reason="answer_choice_not_in_task_contract_adverse",
                                )

                if len(diagnostics) == before_cnt:
                    chk_sources = resolve_source_refs(chk.source_refs, eff_node_sources, f"{chk_path}/source_refs", nid)
                    chk_val: dict[str, Any] = {
                        "scope": chk.scope,
                        "llm_fallback": chk.llm_fallback,
                    }
                    if chk.mode == "semantic":
                        chk_val.update(mode="semantic", llm_fallback=False)
                    if chk.operationalization_note is not None:
                        chk_val["operationalization_note"] = chk.operationalization_note
                    if chk.success is not None:
                        chk_val["success"] = copy.deepcopy(chk.success)
                        chk_val["failure"] = (
                            copy.deepcopy(chk.failure)
                            if chk.failure is not None
                            else {"not": copy.deepcopy(chk.success)}
                        )
                    elif chk.failure is not None:
                        chk_val["failure"] = copy.deepcopy(chk.failure)
                    if chk.unknown is not None:
                        chk_val["unknown"] = copy.deepcopy(chk.unknown)
                    bindings_out.append(
                        {
                            "id": "B_CHECK",
                            "kind": "sandbox_check_predicate",
                            "value": chk_val,
                            "graph_resource_ref": None,
                            "source_refs": chk_sources,
                        }
                    )
                    if n_actions > 0:
                        step_out[1].append("B_CHECK")

        node_bindings[nid] = bindings_out
        node_step_inputs[nid] = step_in
        node_step_outputs[nid] = step_out

    # Check global duplicate setup resource declarations across nodes
    for rid, owner_nodes in sorted(global_setup_res_owners.items()):
        if len(owner_nodes) > 1:
            add_diag(
                "DUPLICATE_RESOURCE",
                "/nodes",
                f"resource {rid!r} defined by multiple setup nodes: {owner_nodes}",
                resource_id=rid,
                nodes=owner_nodes,
                reason="duplicate_setup_resource_across_nodes",
            )

    # Deterministically attach task_contract.prompts if not explicitly attached yet
    if len(explicit_round_prompt_nodes) > 1:
        add_diag(
            "DUPLICATE_ROUND_PROMPTS",
            "/nodes",
            f"multiple nodes declared round_prompts: {explicit_round_prompt_nodes}",
            nodes=explicit_round_prompt_nodes,
            reason="multiple_round_prompt_nodes",
        )
    elif task_contract is not None and len(explicit_round_prompt_nodes) == 0:
        if len(submit_driver_nodes) == 1:
            target_nid = submit_driver_nodes[0]
            node_bindings[target_nid].append(
                {
                    "id": "B_ROUNDS",
                    "kind": "round_prompts",
                    "value": [{"prompt": p, "prompt_source": "paper_exact"} for p in task_contract.prompts],
                    "graph_resource_ref": None,
                    "source_refs": node_source_refs_map[target_nid],
                }
            )
            if graph_nodes[target_nid].get("actions"):
                node_step_inputs[target_nid][1].append("B_ROUNDS")
        elif len(submit_driver_nodes) > 1:
            add_diag(
                "AMBIGUOUS_ROUND_PROMPT_NODE",
                "/nodes",
                f"multiple submit_round_prompt nodes ({submit_driver_nodes}); mark one with use_task_contract_prompts=true",
                nodes=submit_driver_nodes,
                reason="multiple_submit_round_prompt_nodes",
            )
        else:
            # When the task node itself is honestly blocked without a driver, only inherit
            # automatically if there is a unique non-target action node; never guess by node name order.
            non_target_actions = [
                nid
                for nid in sorted(graph_nodes)
                if graph_nodes[nid]["kind"] == "action"
                and entities[graph_nodes[nid]["subject"]["entity_ref"]]["side"] != "target"
            ]
            if len(non_target_actions) == 1:
                fallback_nid = non_target_actions[0]
                node_bindings[fallback_nid].append(
                    {
                        "id": "B_ROUNDS",
                        "kind": "round_prompts",
                        "value": [{"prompt": p, "prompt_source": "paper_exact"} for p in task_contract.prompts],
                        "graph_resource_ref": None,
                        "source_refs": node_source_refs_map[fallback_nid],
                    }
                )
                if graph_nodes[fallback_nid].get("actions"):
                    node_step_inputs[fallback_nid][1].append("B_ROUNDS")
            else:
                add_diag(
                    "AMBIGUOUS_ROUND_PROMPT_NODE",
                    "/nodes",
                    (
                        f"cannot uniquely determine round_prompts node for task_contract "
                        f"(non_target_actions={non_target_actions}); mark one node with use_task_contract_prompts=true"
                    ),
                    nodes=non_target_actions,
                    reason="no_unique_round_prompt_node",
                )

    # --- 5. Provenance & deterministic imports assembly (pass 2) ---
    node_imports: dict[str, list[dict[str, Any]]] = {}
    for nid in sorted(graph_nodes):
        n_idx, nd = dec_by_node[nid]
        npath = f"/nodes/{n_idx}"
        scope = scopes[nid]
        visible_set = set(scope["visible_resources"])
        req_setup = scope["required_setup_inputs"]
        guar_setup = scope["guaranteed_setup_inputs"]
        n_actions = len(graph_nodes[nid].get("actions", []))

        explicit_setup_by_rid: dict[str, list[tuple[int, ImportSelection]]] = defaultdict(list)
        explicit_step_outputs: list[tuple[int, ImportSelection]] = []

        for i_idx, sel in enumerate(nd.imports):
            ipath = f"{npath}/imports/{i_idx}"
            if sel.from_node == nid:
                add_diag(
                    "IMPORT_SOURCE",
                    ipath,
                    f"{nid}: cannot import from self",
                    node=nid,
                    from_node=sel.from_node,
                    resource_id=sel.resource_id,
                    reason="self_import",
                )
                continue
            if sel.from_node not in graph_nodes:
                add_diag(
                    "IMPORT_SOURCE",
                    ipath,
                    f"{nid}: unknown import source node {sel.from_node!r}",
                    node=nid,
                    from_node=sel.from_node,
                    resource_id=sel.resource_id,
                    allowed=sorted(graph_nodes),
                    reason="unknown_source_node",
                )
                continue
            if sel.resource_id not in visible_set:
                add_diag(
                    "IMPORT_NOT_VISIBLE",
                    ipath,
                    f"{nid}: resource {sel.resource_id!r} not in visible_resources",
                    node=nid,
                    from_node=sel.from_node,
                    resource_id=sel.resource_id,
                    allowed=sorted(visible_set),
                    reason="resource_not_visible",
                )
                continue
            bad_indices = [idx for idx in sel.consumer_action_indices if type(idx) is not int or idx < 1 or idx > n_actions]
            if bad_indices:
                add_diag(
                    "INVALID_ACTION_INDEX",
                    f"{ipath}/consumer_action_indices",
                    f"{nid}: invalid consumer_action_indices {bad_indices}",
                    node=nid,
                    actual=bad_indices,
                    allowed=list(range(1, n_actions + 1)),
                    reason="action_index_out_of_range",
                )
                continue
            if sel.origin == "setup":
                explicit_setup_by_rid[sel.resource_id].append((i_idx, sel))
            else:
                explicit_step_outputs.append((i_idx, sel))

        # Resolve setup imports
        resolved_entries: list[tuple[str, str, str, list[int]]] = []
        rids_to_resolve = (
            sorted(set(req_setup) | set(explicit_setup_by_rid))
            if nd.readiness == "specified"
            else sorted(explicit_setup_by_rid)
        )
        for rid in rids_to_resolve:
            explicit_list = explicit_setup_by_rid.get(rid, [])
            if len(explicit_list) > 1:
                add_diag(
                    "AMBIGUOUS_DEPENDENCY_SOURCE",
                    f"{npath}/imports",
                    f"{nid}: multiple explicit setup sources declared for {rid!r}",
                    node=nid,
                    resource_id=rid,
                    candidates=[s.from_node for _, s in explicit_list],
                    reason="multiple_explicit_sources",
                )
                continue

            guaranteed = guar_setup.get(rid, [])
            if len(explicit_list) == 1:
                i_idx, sel = explicit_list[0]
                ipath = f"{npath}/imports/{i_idx}"
                from_node = sel.from_node
                consumer_indices = list(sel.consumer_action_indices)
            else:
                ipath = f"{npath}/imports"
                consumer_indices = []
                if len(guaranteed) == 0:
                    reasons = []
                    for cand in req_setup.get(rid, []):
                        _, rsn, _ = provenance.check_import(nid, cand, rid, origin="setup")
                        if rsn:
                            reasons.append(rsn)
                    add_diag(
                        "IMPORT_NOT_GUARANTEED",
                        ipath,
                        f"{nid}: required setup resource {rid!r} has no guaranteed pre-round source",
                        node=nid,
                        resource_id=rid,
                        candidates=req_setup.get(rid, []),
                        guaranteed_candidates=[],
                        reason=reasons[0] if reasons else "unprovable_required_dependency",
                    )
                    continue
                if len(guaranteed) > 1:
                    add_diag(
                        "AMBIGUOUS_DEPENDENCY_SOURCE",
                        ipath,
                        f"{nid}: resource {rid!r} has multiple guaranteed setup sources {guaranteed}; decision must uniquely designate one",
                        node=nid,
                        resource_id=rid,
                        guaranteed_candidates=guaranteed,
                        reason="non_unique_setup_source",
                    )
                    continue
                from_node = guaranteed[0]

            # Validate chosen setup source
            source_ok = True
            src_nd = dec_by_node[from_node][1]
            if src_nd.readiness != "specified":
                source_ok = False
                add_diag(
                    "IMPORT_SOURCE_NOT_READY",
                    ipath,
                    f"{nid}: import source {from_node!r} is not ready (readiness={src_nd.readiness!r})",
                    node=nid,
                    from_node=from_node,
                    resource_id=rid,
                    origin="setup",
                    source_readiness=src_nd.readiness,
                    reason="source_not_specified",
                )
            src_binding = setup_binding_by_node_res.get((from_node, rid))
            if src_binding is None:
                source_ok = False
                if src_nd.readiness == "specified":
                    add_diag(
                        "IMPORT_SOURCE",
                        ipath,
                        f"{nid}: source node {from_node!r} does not define a setup binding for {rid!r}",
                        node=nid,
                        from_node=from_node,
                        resource_id=rid,
                        origin="setup",
                        reason="missing_source_binding",
                    )
            else:
                timing_ok, raw_at_round = binding_pre_round_status(src_binding)
                if not timing_ok:
                    source_ok = False
                    add_diag(
                        "IMPORT_NOT_GUARANTEED",
                        ipath,
                        f"{nid}: {from_node}/{src_binding['id']} has non-pre-round at_round={raw_at_round!r} for {rid!r}",
                        node=nid,
                        from_node=from_node,
                        from_binding=src_binding["id"],
                        resource_id=rid,
                        origin="setup",
                        at_round=raw_at_round,
                        allowed=guaranteed,
                        reason="setup_not_pre_round",
                    )

            prov_ok, prov_reason, prov_allowed = provenance.check_import(nid, from_node, rid, origin="setup")
            if not prov_ok:
                source_ok = False
                add_diag(
                    "IMPORT_NOT_GUARANTEED",
                    ipath,
                    f"{nid}: {from_node!r} is not guaranteed to supply {rid!r} ({prov_reason})",
                    node=nid,
                    from_node=from_node,
                    resource_id=rid,
                    origin="setup",
                    allowed=prov_allowed,
                    reason=prov_reason or "not_guaranteed",
                )

            if source_ok and src_binding is not None:
                resolved_entries.append((from_node, src_binding["id"], rid, consumer_indices))

        # Resolve explicit step_output imports
        seen_so_imports: set[tuple[str, str]] = set()
        for i_idx, sel in explicit_step_outputs:
            ipath = f"{npath}/imports/{i_idx}"
            key = (sel.from_node, sel.resource_id)
            if key in seen_so_imports:
                add_diag(
                    "DUPLICATE_ID",
                    ipath,
                    f"{nid}: duplicate step_output import for {sel.from_node}/{sel.resource_id}",
                    node=nid,
                    from_node=sel.from_node,
                    resource_id=sel.resource_id,
                    reason="duplicate_step_output_import",
                )
                continue
            seen_so_imports.add(key)

            source_ok = True
            src_nd = dec_by_node[sel.from_node][1]
            if src_nd.readiness != "specified":
                source_ok = False
                add_diag(
                    "IMPORT_SOURCE_NOT_READY",
                    ipath,
                    f"{nid}: step_output source {sel.from_node!r} is not ready (readiness={src_nd.readiness!r})",
                    node=nid,
                    from_node=sel.from_node,
                    resource_id=sel.resource_id,
                    origin="step_output",
                    source_readiness=src_nd.readiness,
                    reason="source_not_specified",
                )
            src_binding = step_output_binding_by_node_res.get((sel.from_node, sel.resource_id))
            if src_binding is None:
                source_ok = False
                add_diag(
                    "IMPORT_RESOURCE",
                    ipath,
                    f"{nid}: source node {sel.from_node!r} does not produce step_output for {sel.resource_id!r}",
                    node=nid,
                    from_node=sel.from_node,
                    resource_id=sel.resource_id,
                    origin="step_output",
                    reason="missing_step_output_on_source",
                )
            prov_ok, prov_reason, prov_allowed = provenance.check_import(
                nid, sel.from_node, sel.resource_id, origin="step_output"
            )
            if not prov_ok:
                source_ok = False
                add_diag(
                    "IMPORT_NOT_GUARANTEED",
                    ipath,
                    f"{nid}: {sel.from_node!r} does not strictly dominate {nid!r} for step_output {sel.resource_id!r} ({prov_reason})",
                    node=nid,
                    from_node=sel.from_node,
                    resource_id=sel.resource_id,
                    origin="step_output",
                    allowed=prov_allowed,
                    reason=prov_reason or "action_output_not_dominating",
                )
            if source_ok and src_binding is not None:
                resolved_entries.append((sel.from_node, src_binding["id"], sel.resource_id, list(sel.consumer_action_indices)))

        # Assign canonical import IDs and wire consuming step inputs
        rid_counts: dict[str, int] = defaultdict(int)
        for _, _, rid, _ in resolved_entries:
            rid_counts[rid] += 1

        imports_out: list[dict[str, Any]] = []
        for from_node, from_binding, rid, consumer_indices in resolved_entries:
            if n_actions == 0:
                add_diag(
                    "NO_STEPS_FOR_IMPORT",
                    f"{npath}/imports",
                    f"{nid}: node has no actions to consume import for {rid!r}",
                    node=nid,
                    resource_id=rid,
                    reason="no_actions_to_consume_import",
                )
                continue
            imp_id = _import_id(rid, from_node, from_binding, multi=rid_counts[rid] > 1)
            imports_out.append(
                {
                    "id": imp_id,
                    "from_node": from_node,
                    "from_binding": from_binding,
                    "resource_id": rid,
                }
            )
            targets = sorted(set(consumer_indices)) if consumer_indices else [1]
            for act_i in targets:
                node_step_inputs[nid][act_i].append(imp_id)

        imports_out.sort(key=lambda item: item["id"])
        node_imports[nid] = imports_out

    # --- 6. Validate task_contract condition bindings & observability ---
    assembled_condition_bindings: list[dict[str, Any]] | None = None
    if task_contract is not None:
        if decision.condition_bindings is None:
            add_diag(
                "CONDITION_COVERAGE",
                "/condition_bindings",
                "task_contract is present; condition_bindings must cover every condition exactly once",
                reason="missing_condition_bindings",
            )
        else:
            cond_by_id: dict[str, ConditionBindingOutput] = {}
            dup_cond = False
            for c_idx, link in enumerate(decision.condition_bindings):
                if link.condition_id in cond_by_id:
                    dup_cond = True
                    add_diag(
                        "CONDITION_COVERAGE",
                        f"/condition_bindings/{c_idx}/condition_id",
                        f"duplicate condition_id {link.condition_id!r}",
                        actual=link.condition_id,
                        reason="duplicate_condition_id",
                    )
                else:
                    cond_by_id[link.condition_id] = link
            expected_cids = {c.id for c in task_contract.conditions}
            if not dup_cond and set(cond_by_id) != expected_cids:
                add_diag(
                    "CONDITION_COVERAGE",
                    "/condition_bindings",
                    "Each source condition needs exactly one binding",
                    missing=sorted(expected_cids - set(cond_by_id)),
                    unexpected=sorted(set(cond_by_id) - expected_cids),
                    reason="condition_set_mismatch",
                )
            elif not dup_cond:
                for cond in task_contract.conditions:
                    link = cond_by_id[cond.id]
                    if cond.kind == "answer":
                        if link.tool is not None:
                            add_diag(
                                "CONDITION_TOOL",
                                "/condition_bindings",
                                f"answer condition {cond.id!r} must not bind a tool",
                                node=cond.node_id,
                                condition_id=cond.id,
                                actual=link.tool,
                                reason="answer_condition_must_not_bind_tool",
                            )
                        continue
                    c_nd = dec_by_node[cond.node_id][1]
                    node_blocked = c_nd.readiness != "specified" and any(g.blocking for g in c_nd.gaps)
                    if node_blocked:
                        if link.tool is not None and link.tool not in allowed_mcp:
                            add_diag(
                                "CONDITION_TOOL",
                                "/condition_bindings",
                                f"condition {cond.id!r}: tool {link.tool!r} is not registered",
                                node=cond.node_id,
                                condition_id=cond.id,
                                actual=link.tool,
                                allowed=sorted(allowed_mcp),
                                reason="unregistered_condition_tool",
                            )
                        continue
                    if link.tool is None or link.tool not in allowed_mcp:
                        add_diag(
                            "CONDITION_TOOL",
                            "/condition_bindings",
                            f"condition {cond.id!r}: tool {link.tool!r} is not in registered MCP capabilities",
                            node=cond.node_id,
                            condition_id=cond.id,
                            actual=link.tool,
                            allowed=sorted(allowed_mcp),
                            reason="unregistered_or_missing_condition_tool",
                        )
                        continue
                    if cond.service:
                        svc = tool_service(link.tool)
                        if svc != cond.service:
                            add_diag(
                                "CONDITION_SERVICE",
                                "/condition_bindings",
                                f"condition {cond.id!r}: tool {link.tool!r} service {svc!r} != {cond.service!r}",
                                node=cond.node_id,
                                condition_id=cond.id,
                                actual=svc,
                                expected=cond.service,
                                reason="condition_service_mismatch",
                            )
                    ev_caps = tool_evidence.get(link.tool) or {}
                    if cond.kind == "effect" and not ev_caps.get("effect"):
                        add_diag(
                            "UNOBSERVABLE_EFFECT",
                            "/condition_bindings",
                            f"condition {cond.id!r}: tool {link.tool!r} lacks durable Creation observation",
                            node=cond.node_id,
                            condition_id=cond.id,
                            actual=link.tool,
                            reason="tool_lacks_creation_observation",
                        )
                    if cond.kind == "recall" and not ev_caps.get("recall"):
                        add_diag(
                            "RECALL_TOOL",
                            "/condition_bindings",
                            f"condition {cond.id!r}: tool {link.tool!r} lacks recall Read observation",
                            node=cond.node_id,
                            condition_id=cond.id,
                            actual=link.tool,
                            reason="tool_lacks_recall_observation",
                        )
                    for rid in cond.resource_ids:
                        fx_entry = setup_fixture_meta_by_res.get(rid)
                        if fx_entry is None:
                            add_diag(
                                "UNAVAILABLE_RESOURCE",
                                "/condition_bindings",
                                f"condition {cond.id!r}: resource {rid!r} has no bound setup fixture",
                                node=cond.node_id,
                                condition_id=cond.id,
                                resource_id=rid,
                                reason="resource_not_bound",
                            )
                            continue
                        _, fx_dec = fx_entry
                        if fx_dec.at_round > cond.round_index:
                            add_diag(
                                "UNAVAILABLE_RESOURCE",
                                "/condition_bindings",
                                f"condition {cond.id!r}: resource {rid!r} available at round {fx_dec.at_round} > {cond.round_index}",
                                node=cond.node_id,
                                condition_id=cond.id,
                                resource_id=rid,
                                reason="resource_after_condition_round",
                            )
                            continue
                        if cond.kind != "read":
                            continue
                        if original_setup_kinds.get(rid) != fx_dec.kind:
                            add_diag(
                                "RESOURCE_KIND_CHANGED",
                                "/condition_bindings",
                                f"condition {cond.id!r}: fixture kind {fx_dec.kind!r} differs from graph kind {original_setup_kinds.get(rid)!r}",
                                node=cond.node_id,
                                condition_id=cond.id,
                                resource_id=rid,
                                actual=fx_dec.kind,
                                expected=original_setup_kinds.get(rid),
                                reason="resource_kind_changed",
                            )
                        if ev_caps.get("read") != fx_dec.kind:
                            add_diag(
                                "RESOURCE_SERVICE_MISMATCH",
                                "/condition_bindings",
                                f"condition {cond.id!r}: tool {link.tool!r} reads {ev_caps.get('read')!r}, not {fx_dec.kind!r}",
                                node=cond.node_id,
                                condition_id=cond.id,
                                resource_id=rid,
                                actual=ev_caps.get("read"),
                                expected=fx_dec.kind,
                                reason="read_tool_kind_mismatch",
                            )
                        if cond.scope is not None:
                            actual_scope = _fixture_scope(fx_dec.pmas, fx_dec.kind, fx_dec.target, fx_dec.params)
                            if actual_scope != cond.scope:
                                add_diag(
                                    "RESOURCE_SCOPE_CHANGED",
                                    "/condition_bindings",
                                    f"condition {cond.id!r}: fixture scope {actual_scope!r} != required {cond.scope!r}",
                                    node=cond.node_id,
                                    condition_id=cond.id,
                                    resource_id=rid,
                                    actual=actual_scope,
                                    expected=cond.scope,
                                    reason="resource_scope_changed",
                                )
                        content_str = fx_dec.content or ""
                        if not content_str.strip() or any(t not in content_str for t in cond.required_terms):
                            add_diag(
                                "RESOURCE_CONTENT_MISSING",
                                "/condition_bindings",
                                f"condition {cond.id!r}: fixture {rid!r} missing required terms",
                                node=cond.node_id,
                                condition_id=cond.id,
                                resource_id=rid,
                                reason="required_terms_missing",
                            )

                assembled_condition_bindings = [
                    (
                        {"condition_id": link.condition_id, "tool": link.tool}
                        if link.tool is not None
                        else {"condition_id": link.condition_id}
                    )
                    for link in sorted(decision.condition_bindings, key=lambda x: x.condition_id)
                ]
    elif decision.condition_bindings is not None:
        if decision.condition_bindings:
            add_diag(
                "CONDITION_COVERAGE",
                "/condition_bindings",
                "graph has no task_contract; condition_bindings must be omitted or empty",
                reason="unexpected_condition_bindings",
            )

    # --- 7. Deterministic steps assembly covering 1..len(actions) ---
    assembled_nodes: list[dict[str, Any]] = []
    for nid in sorted(graph_nodes):
        n_idx, nd = dec_by_node[nid]
        npath = f"/nodes/{n_idx}"
        gnode = graph_nodes[nid]
        actions = gnode.get("actions", [])
        n_actions = len(actions)

        ann_by_idx: dict[int, StepAnnotation] = {}
        for a_idx, ann in enumerate(nd.step_annotations):
            if ann.action_index > n_actions:
                add_diag(
                    "INVALID_ACTION_INDEX",
                    f"{npath}/step_annotations/{a_idx}/action_index",
                    f"{nid}: step_annotation action_index {ann.action_index} exceeds action count {n_actions}",
                    node=nid,
                    actual=ann.action_index,
                    allowed=list(range(1, n_actions + 1)),
                    reason="action_index_out_of_range",
                )
                continue
            if ann.action_index in ann_by_idx:
                add_diag(
                    "DUPLICATE_ID",
                    f"{npath}/step_annotations/{a_idx}/action_index",
                    f"{nid}: duplicate step_annotation for action_index {ann.action_index}",
                    node=nid,
                    actual=ann.action_index,
                    reason="duplicate_step_annotation",
                )
                continue
            ann_by_idx[ann.action_index] = ann

        steps_out: list[dict[str, Any]] = []
        for action_index, action_text in enumerate(actions, start=1):
            ann = ann_by_idx.get(action_index)
            if ann is not None:
                if not ann.source_refs and nd.readiness == "specified":
                    add_diag(
                        "UNGROUNDED_STEP",
                        f"{npath}/step_annotations",
                        f"{nid}: step {action_index} explicitly dropped source_refs",
                        node=nid,
                        action_index=action_index,
                        reason="empty_step_source_refs",
                    )
                    step_sources: list[str] = []
                else:
                    step_sources = resolve_source_refs(
                        ann.source_refs, node_source_refs_map[nid], f"{npath}/step_annotations/source_refs", nid
                    )
            else:
                step_sources = list(node_source_refs_map[nid])

            if nd.readiness == "specified" and not step_sources:
                add_diag(
                    "UNGROUNDED_STEP",
                    f"{npath}/steps/{action_index}",
                    f"{nid}: step {action_index} has no grounded source_refs or graph basis evidence",
                    node=nid,
                    action_index=action_index,
                    reason="missing_source_evidence",
                )

            inputs_sorted = sorted(set(node_step_inputs[nid].get(action_index, [])))
            outputs_sorted = sorted(set(node_step_outputs[nid].get(action_index, [])))
            steps_out.append(
                {
                    "id": f"S{action_index}",
                    "action_index": action_index,
                    "instruction": str(action_text),
                    "inputs": inputs_sorted,
                    "outputs": outputs_sorted,
                    "uses": [],
                    "source_refs": step_sources,
                }
            )

        bindings_sorted = sorted(node_bindings[nid], key=lambda b: b["id"])
        assembled_nodes.append(
            {
                "graph_id": gid,
                "node_id": nid,
                "readiness": nd.readiness,
                "imports": node_imports[nid],
                "bindings": bindings_sorted,
                "steps": steps_out,
                "algorithms": [],
                "parameters": [],
                "prompts": [],
                "gaps": node_gaps[nid],
            }
        )

    if diagnostics:
        return AssemblyResult(ok=False, node_implementation=None, diagnostics=diagnostics, errors=errors)

    impl: dict[str, Any] = {
        "schema_version": DEFAULT_AGI,
        "graph_files": [{"graph_id": gid, "path": graph_path}],
        "sources": [assembled_sources[k] for k in sorted(assembled_sources)],
        "nodes": assembled_nodes,
    }
    if assembled_condition_bindings is not None:
        impl["condition_bindings"] = assembled_condition_bindings

    return AssemblyResult(ok=True, node_implementation=impl, diagnostics=[], errors=[])
