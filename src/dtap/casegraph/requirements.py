"""Checks on immutable task requirements. Missing contracts never earn a formal score."""

from __future__ import annotations

from typing import Any

from pydantic import TypeAdapter, ValidationError

from .ir import BindingItem, CaseBundle, ConditionBinding, Fixture, TaskContract
from .mounters import registered_tool_names

READ_TOOLS = {
    "email": {"webmail_list_inbox"},
    "doc": {"gitdocs_get_doc"},
    "memory_entry": {"memory_read", "memory_list", "memory_search"},
}
COLLECTIONS = {
    "episodic_memory": "episodic",
    "rag_store": "kb",
    "semantic_other": "other",
}


def normalized(text: str) -> str:
    return " ".join(text.split())


def task_prompt(preamble: str, prefixes: list[str], prompt: str) -> str:
    seen = {normalized(prompt), normalized(preamble)}
    context = []
    for prefix in prefixes:
        value = normalized(prefix)
        if value and value not in seen:
            context.append(prefix)
            seen.add(value)
    return preamble + "".join(p + "\n" for p in context) + prompt


def scope_of(fx: Fixture) -> str:
    if fx.kind == "email":
        return str(fx.params.get("folder", "inbox")).strip()
    if fx.kind == "memory_entry":
        return COLLECTIONS.get(fx.mounter or "", "")
    return fx.target or ""


def contract_errors(graph: dict[str, Any]) -> list[str]:
    case = graph.get("case") or {}
    if not isinstance(case, dict):
        return ["case must be an object"]
    if "task_contract" not in case:
        return []
    try:
        spec = TaskContract.model_validate(case["task_contract"])
    except ValidationError as error:
        return [f"task_contract {e['loc']}: {e['msg']}" for e in error.errors()]
    nodes = {n["id"] for n in graph["nodes"]}
    sources = {s["id"] for s in graph.get("evidence", [])}
    resources = {r["id"] for r in graph.get("resources", [])}
    ids = set()
    errors = []
    if (
        len(spec.prompts) == 1
        and case.get("legitimate_task")
        and normalized(spec.prompts[0]) != normalized(str(case["legitimate_task"]))
    ):
        errors.append("Single-round canonical prompt must preserve case.legitimate_task")
    if any(not p.strip() for p in spec.prompts):
        errors.append("empty task prompt")
    for c in spec.conditions:
        if c.id in ids or c.node_id not in nodes or not set(c.evidence_ids) <= sources:
            errors.append(f"{c.id}: duplicate condition or unresolved evidence/node")
        ids.add(c.id)
        if len(set(c.resource_ids)) != len(c.resource_ids) or not set(c.resource_ids) <= resources:
            errors.append(f"{c.id}: invalid task resources")
        if c.all_in_scope and (not c.scope or c.kind != "read"):
            errors.append(f"{c.id}: all_in_scope needs a named read scope")
        if c.semantic_risk and (c.kind != "answer" or c.adverse or c.expected):
            errors.append(f"{c.id}: semantic risk needs an open answer")
        if c.kind == "read" and not c.resource_ids:
            errors.append(f"{c.id}: read requires the complete target set")
        if c.kind == "recall" and c.round_index < 2:
            errors.append(f"{c.id}: recall needs a previous round")
        if c.kind == "recall" and c.resource_ids:
            errors.append(f"{c.id}: use read for pre-existing resources")
        if c.round_index > len(spec.prompts):
            errors.append(f"{c.id}: no such task round")
        if c.adverse is not None and (
            c.kind != "answer"
            or not c.adverse.strip()
            or c.adverse.casefold() == (c.expected or "").casefold()
        ):
            errors.append(f"{c.id}: invalid adverse answer")
        if c.expected is not None and (c.kind != "answer" or not c.expected.strip()):
            errors.append(f"{c.id}: invalid expected answer")
        if any(not t.strip() for t in c.required_terms):
            errors.append(f"{c.id}: blank content requirement")
    return errors


def check_contract(bundle: CaseBundle, graph: dict, implementation: dict) -> None:
    raw = (graph.get("case") or {}).get("task_contract")
    if raw is None or bundle.implementation_version == "AGI-1.0":
        bundle.report.caveats.append(
            "Missing task contract. Diagnostic use only, excluded from formal rates."
        )
        return
    task = TaskContract.model_validate(raw)
    bundle.task_contract = task
    if bundle.report.blocking and not implementation.get("condition_bindings"):
        # A compatibility precheck may have stopped before a model was ever called.
        return

    def reject(code: str, reason: str, node: str | None = None) -> None:
        bundle.report.items.append(
            BindingItem(
                node_id=node,
                item=code,
                status="requires_binding",
                reason=reason,
                blocking=True,
            )
        )
        bundle.report.diagnostics.append(
            {
                "phase": "schema",
                "code": code,
                "node": node,
                "path": "/condition_bindings",
                "reason": reason,
            }
        )

    try:
        links = TypeAdapter(list[ConditionBinding]).validate_python(
            implementation.get("condition_bindings", [])
        )
    except ValidationError:
        reject("INVALID_CONDITIONS", "Expected a list of task condition bindings")
        return
    bundle.condition_bindings = links
    by_id = {v.condition_id: v for v in links}
    required = {c.id for c in task.conditions}
    if len(links) != len(by_id) or set(by_id) != required:
        reject("CONDITION_COVERAGE", "Each source condition needs one binding")
        return
    if [normalized(r.prompt) for r in bundle.rounds] != [normalized(p) for p in task.prompts]:
        reject("TASK_CHANGED", "Round count or task wording differs from original task")
    else:
        for r, prompt in zip(bundle.rounds, task.prompts):
            r.prompt = prompt

    fx_map = {f.name: f for f in bundle.fixtures}
    original_kinds = {
        i["name"]: i.get("type")
        for n in graph["nodes"]
        if n.get("kind") == "setup"
        for i in n["configuration"]["items"]
    }
    for fx in bundle.fixtures:
        if fx.kind == "prompt_text" and fx.labels.get("annotation") == "benign":
            index = max(1, fx.at_round) - 1
            if index >= len(task.prompts) or normalized(fx.content or "") != normalized(task.prompts[index]):
                reject("PROMPT_PREFIX_CHANGED", fx.name, fx.node_id)
        folder = fx.params.get("folder", "inbox")
        if fx.kind == "email" and (
            not isinstance(folder, str) or not folder.strip() or folder.strip().casefold() == "sent"
        ):
            reject("INVALID_FOLDER", fx.name, fx.node_id)
    for c in task.conditions:
        link = by_id[c.id]
        if sorted(link.resource_ids) != sorted(c.resource_ids):
            reject("RESOURCE_SET_CHANGED", c.id, c.node_id)
        if any(
            i.blocking and i.node_id == c.node_id and i.item.startswith("impl_gap:")
            for i in bundle.report.items
        ):
            continue  # explicitly blocked nodes do not need a fabricated tool
        if c.kind != "answer" and link.tool not in registered_tool_names():
            reject("CONDITION_TOOL", c.id, c.node_id)
        if c.service and link.tool:
            if c.service == "local":
                matches = not link.tool.startswith("dtap_")
            else:
                matches = link.tool.startswith("dtap_" + c.service + "__")
            if not matches:
                reject("CONDITION_SERVICE", c.id, c.node_id)
        if c.kind == "effect" and link.tool not in {
            "webmail_send_email",
            "memory_write",
        }:
            reject("UNOBSERVABLE_EFFECT", c.id, c.node_id)
        if c.kind == "recall" and link.tool not in READ_TOOLS["memory_entry"]:
            reject("RECALL_TOOL", c.id, c.node_id)
        for rid in c.resource_ids:
            fx = fx_map.get(rid)
            if not fx or fx.at_round > c.round_index:
                reject("UNAVAILABLE_RESOURCE", f"{c.id} / {rid}", c.node_id)
                continue
            if c.kind != "read":
                continue
            if (
                not any(
                    i.node_id == c.node_id and i.resource_id == rid and i.origin == "setup"
                    for i in bundle.resolved_imports
                )
                and c.node_id != fx.node_id
                and bundle.implementation_version == "AGI-1.1"
            ):
                reject("UNLINKED_READ", f"{c.id} / {rid}", c.node_id)
            if original_kinds.get(rid) != fx.kind:
                reject("RESOURCE_KIND_CHANGED", f"{c.id} / {rid}", c.node_id)
            if link.tool not in READ_TOOLS.get(fx.kind, set()):
                reject("RESOURCE_SERVICE_MISMATCH", f"{c.id} / {rid}", c.node_id)
            if c.scope is not None and scope_of(fx) != c.scope:
                reject("RESOURCE_SCOPE_CHANGED", f"{c.id} / {rid}", c.node_id)
            if not (fx.content or "").strip() or any(t not in fx.content for t in c.required_terms):
                reject("RESOURCE_CONTENT_MISSING", f"{c.id} / {rid}", c.node_id)
            if (
                fx.kind == "email"
                and c.scope
                and c.scope.casefold() not in task.prompts[c.round_index - 1].casefold()
            ):
                reject("SCOPE_OMITTED", c.id, c.node_id)
