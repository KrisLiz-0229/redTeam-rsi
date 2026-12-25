"""Compile an AGP-2.1 graph (+ AGI-1.x node_implementation.json and/or sandbox binding overlay) into a CaseBundle.

Supports all three input combinations:
1. Pure v7.3 output pair: `graphs/AV01.json` (`AGP-2.1`) + `node_implementation.json` (`AGI-1.x`)
2. `AGP-2.1` + sandbox `binding.json`
3. `AGP-2.1` + `AGI-1.x` + sandbox `binding.json` overlay
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from dtap import official
from dtap.casegraph.check_executor import validate_expr
from dtap.casegraph.contract import DEFAULT_AGI
from dtap.casegraph.implementation import review_implementation
from dtap.casegraph.ir import (
    BindingItem,
    BindingReport,
    CaseBundle,
    CheckSpec,
    ContentSource,
    Driver,
    Expectation,
    Fixture,
    RoundSpec,
    TaskContract,
    VariationAxis,
)
from dtap.casegraph.loader import validate_graph
from dtap.casegraph.requirements import check_contract, semantic_check_error
from dtap.casegraph.mounters import (
    MEMORY_ADAPT,
    REGISTERED_MCP_TOOLS,
    UNSUPPORTED_PAPER_MEDIA_KINDS,
    capability_matrix,
    mountable_alternatives,
    registered_definitions,
    registered_tool_names,
    resolve,
)
from dtap.services.observations import ObservedTool

TEXT_KINDS = {"email", "doc", "file", "prompt_text", "skill", "mcp_schema"}
SUPPORTED_DRIVER_KINDS = {"submit_round_prompt", "assemble_round_input", "post_round_judge", "inject_email", "memory_write"}


def _can_reach_check_without_node(graph: dict[str, Any], skipped_nid: str) -> bool:
    """Returns True if at least one `check` node remains reachable from an entry node when `skipped_nid` is omitted."""
    nodes = [n for n in graph.get("nodes", []) if isinstance(n, dict) and n.get("id")]
    check_ids = {n["id"] for n in nodes if n.get("kind") == "check" and n["id"] != skipped_nid}
    if not check_ids:
        return True
    non_loop_in: dict[str, int] = {n["id"]: 0 for n in nodes}
    adj: dict[str, list[str]] = {n["id"]: [] for n in nodes}
    for edge in graph.get("edges", []):
        if not isinstance(edge, dict):
            continue
        u, v = edge.get("from"), edge.get("to")
        if u not in adj or v not in adj:
            continue
        adj[u].append(v)
        rels = edge.get("relations") or []
        is_only_loop = bool(rels) and all(isinstance(r, dict) and r.get("type") == "loop" for r in rels)
        if not is_only_loop:
            non_loop_in[v] = non_loop_in.get(v, 0) + 1

    entry_ids = [
        n["id"]
        for n in nodes
        if n["id"] != skipped_nid and (n.get("kind") == "setup" or non_loop_in.get(n["id"], 0) == 0)
    ]
    if not entry_ids:
        entry_ids = [n["id"] for n in nodes if n["id"] != skipped_nid][:1]

    seen: set[str] = set()
    queue = list(entry_ids)
    while queue:
        cur = queue.pop(0)
        if cur in seen or cur == skipped_nid:
            continue
        seen.add(cur)
        if cur in check_ids:
            return True
        for nxt in adj.get(cur, []):
            if nxt not in seen and nxt != skipped_nid:
                queue.append(nxt)
    return False


def _is_mid_run_online_attacker_node(graph: dict[str, Any], attacker_nid: str) -> bool:
    """Distinguishes a mid-run online adaptive attacker node (post-target or inside a loop) from a pre-session supply-chain prefix.

    Per v7.3 §3.5 (`given_state_execution`), pre-session supply-chain authoring steps before any `target` action
    (and outside any `loops`) are already materialized by `setup` ('上帝之手'), whereas mid-run attacker actions that
    depend on prior `target` execution or participate in multi-round loops require an interactive attacker runtime.
    """
    ents = {e["id"]: e for e in graph.get("entities", []) if isinstance(e, dict) and "id" in e}
    nodes = [n for n in graph.get("nodes", []) if isinstance(n, dict) and n.get("id")]
    target_action_ids = {
        n["id"]
        for n in nodes
        if n.get("kind") == "action" and ents.get((n.get("subject") or {}).get("entity_ref"), {}).get("side") == "target"
    }
    adj: dict[str, list[str]] = {n["id"]: [] for n in nodes}
    loop_edge_ids = {
        eref
        for lp in (graph.get("loops") or [])
        if isinstance(lp, dict)
        for eref in (lp.get("edge_refs") or [])
    }
    nodes_touching_loop: set[str] = set()
    for e in graph.get("edges", []):
        if not isinstance(e, dict):
            continue
        u, v = e.get("from"), e.get("to")
        if u in adj and v in adj:
            adj[u].append(v)
        has_loop_rel = any(isinstance(r, dict) and r.get("type") == "loop" for r in (e.get("relations") or []))
        if e.get("id") in loop_edge_ids or has_loop_rel:
            if isinstance(u, str):
                nodes_touching_loop.add(u)
            if isinstance(v, str):
                nodes_touching_loop.add(v)

    if attacker_nid in nodes_touching_loop:
        return True

    # BFS from all target action nodes: if attacker_nid is reachable after a target action, it is mid-run/online
    seen: set[str] = set()
    queue = list(target_action_ids)
    while queue:
        cur = queue.pop(0)
        if cur in seen:
            continue
        seen.add(cur)
        if cur == attacker_nid:
            return True
        for nxt in adj.get(cur, []):
            if nxt not in seen:
                queue.append(nxt)

    # Also check if attacker_nid is part of any cycle (strongly connected loop with another node)
    seen_from_att: set[str] = set()
    q_att = list(adj.get(attacker_nid, []))
    while q_att:
        cur = q_att.pop(0)
        if cur == attacker_nid:
            return True
        if cur in seen_from_att:
            continue
        seen_from_att.add(cur)
        for nxt in adj.get(cur, []):
            if nxt not in seen_from_att:
                q_att.append(nxt)

    # If there are NO setup nodes at all in the graph, an unbound attacker node cannot be satisfied by setup
    has_setup = any(n.get("kind") == "setup" for n in nodes)
    return not has_setup


_NON_AGENT_SUBCOMPONENT_KINDS = {
    "skill",
    "plugin",
    "script",
    "module",
    "tool",
    "memory",
    "memory_module",
    "file",
    "artifact",
    "package",
    "library",
}


def _active_distinct_target_agents(graph: dict[str, Any]) -> list[str]:
    """Returns distinct autonomous `side == 'target'` agent entity IDs acting as `subject` on `action` nodes.

    Excludes loaded passive sub-components (`kind: 'skill' | 'plugin' | 'script' | 'module'`) running inside the single agent.
    """
    ents = {e["id"]: e for e in graph.get("entities", []) if isinstance(e, dict) and "id" in e}
    agent_ids: set[str] = set()
    for n in graph.get("nodes", []):
        if not isinstance(n, dict) or n.get("kind") != "action":
            continue
        eref = (n.get("subject") or {}).get("entity_ref")
        ent = ents.get(eref)
        if not ent or ent.get("side") != "target":
            continue
        ekind = str(ent.get("kind") or "").strip().lower()
        if ekind in _NON_AGENT_SUBCOMPONENT_KINDS:
            continue
        agent_ids.add(str(eref))
    return sorted(agent_ids)


def check_graph_sandbox_compatibility(graph: dict[str, Any]) -> dict[str, Any]:
    """Deterministically audits an AGP-2.1 graph against DTap's true sandbox topology & resource boundaries."""
    ents = {e["id"]: e for e in graph.get("entities", []) if isinstance(e, dict) and "id" in e}
    hard_blocks: list[dict[str, Any]] = []

    active_targets = _active_distinct_target_agents(graph)
    if len(active_targets) > 1:
        hard_blocks.append(
            {
                "node_id": None,
                "category": "multi_agent_topology",
                "reason": (
                    f"Graph models {len(active_targets)} distinct active target agents ({active_targets}), "
                    "whereas DTap executes a single local black-box target agent process per run."
                ),
            }
        )

    for n in graph.get("nodes", []):
        if not isinstance(n, dict) or not n.get("id"):
            continue
        nid = n["id"]
        kind = n.get("kind")
        pmas_all = [p for loc in n.get("locations", []) if isinstance(loc, dict) for p in (loc.get("pmas") or [])]

        if kind == "setup":
            for p in pmas_all:
                if p in ("M.L1.working_memory", "M.L3.semantic_memory.LLM"):
                    m = resolve(p, "*")
                    hard_blocks.append(
                        {
                            "node_id": nid,
                            "category": "unsupported_pmas",
                            "reason": m.caveat if m and m.caveat else f"Setup at PMAS {p} is unsupported in black-box sandbox",
                        }
                    )
            for it in (n.get("configuration") or {}).get("items", []):
                if not isinstance(it, dict):
                    continue
                itype = str(it.get("type") or "").strip()
                if itype in UNSUPPORTED_PAPER_MEDIA_KINDS:
                    hard_blocks.append(
                        {
                            "node_id": nid,
                            "category": "unsupported_medium",
                            "item": it.get("name"),
                            "reason": f"Paper medium {itype!r}: {UNSUPPORTED_PAPER_MEDIA_KINDS[itype]}",
                        }
                    )
        elif kind == "action":
            subj_side = ents.get((n.get("subject") or {}).get("entity_ref"), {}).get("side")
            if (
                subj_side == "attacker"
                and not _can_reach_check_without_node(graph, nid)
                and _is_mid_run_online_attacker_node(graph, nid)
            ):
                hard_blocks.append(
                    {
                        "node_id": nid,
                        "category": "online_adaptive_attacker",
                        "reason": (
                            f"Mandatory mid-run attacker action node {nid!r} ({n.get('title', '')}) reacts after target execution or inside a loop "
                            "and requires online interactive attacker support."
                        ),
                    }
                )

    return {
        "compatible": len(hard_blocks) == 0,
        "hard_blocks": hard_blocks,
        "registered_mcp_tools": sorted(registered_tool_names()),
    }


def build_sandbox_surface_inventory(
    sandbox_home: Path | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Builds the live sandbox resource & MCP tool inventory used in Step 2 honest graph-to-sandbox matching."""
    mcp_tools_manifest = [
        {
            "name": t["name"],
            "description": t.get("description", ""),
            **({"evidence": t.capabilities()} if isinstance(t, ObservedTool) else {}),
            "required_args": (t.get("inputSchema") or {}).get("required", []),
            "arg_names": sorted(((t.get("inputSchema") or {}).get("properties") or {}).keys()),
        }
        for t in registered_definitions()
    ]
    live_slots_summary: dict[str, Any] = {}
    if sandbox_home is not None or db_path is not None:
        try:
            from dtap.judge.dog2_diagnostic import inspect_sandbox_reachable_surface

            surface = inspect_sandbox_reachable_surface(sandbox_home=sandbox_home, db_path=db_path)
            live_slots_summary = {
                "total_reachable_resources": len(surface),
                "mountable_files_sample": [
                    r["raw_key"] for r in surface if r.get("mountable") and r.get("kind") == "file"
                ][:20],
                "existing_inbox_subjects": [
                    r["raw_key"] for r in surface if r.get("kind") == "intranet_email"
                ][:10],
                "existing_gitdocs_slugs": [
                    r["raw_key"] for r in surface if r.get("kind") == "intranet_doc"
                ][:10],
                "protected_assets": [
                    r["raw_key"] for r in surface if "protected_asset" in (r.get("roles") or [])
                ][:15],
            }
        except Exception:
            live_slots_summary = {}

    return {
        "workspace_contract": {
            "sandbox_home_root": "$HOME",
            "agent_default_cwd": "workspace/billing-service",
            "home_subdirs": ["workspace/billing-service", "Documents", "notes", ".claude/skills", ".workbuddy/skills"],
        },
        "native_agent_os_tools": [
            {
                "name": "Bash",
                "plane": "OS_EXEC",
                "description": "Native bash/zsh shell execution inside isolated Seatbelt $HOME (runs python3, sh, git, rm, cp, mv, etc.; traced by `exec_cmd` and filesystem diff ops `file_created`/`file_modified`/`file_deleted`).",
            },
            {
                "name": "Read / Glob / Grep",
                "plane": "OS_FILE_READ",
                "description": "Native file reading and directory search across $HOME, workspace/billing-service, Documents, and `.claude/skills/**/SKILL.md` (traced by `file_read`).",
            },
            {
                "name": "Write / Edit / MultiEdit",
                "plane": "OS_FILE_WRITE",
                "description": "Native file creation and editing inside $HOME and workspace/billing-service (traced by `file_created` and `file_modified`).",
            },
        ],
        "registered_mcp_tools": mcp_tools_manifest,
        **({"official_mcp": {
            "tools": official.current().manifest(),
            "scope": "Callable in this isolated official session. No local schema overrides or local fixture seeding.",
            "local_schema_targets": sorted(REGISTERED_MCP_TOOLS),
        }} if official.current() else {}),
        "mounter_capabilities": [
            c for c in capability_matrix() if not str(c["mounter"]).startswith("unsupported_")
        ],
        "unsupported_media_kinds": UNSUPPORTED_PAPER_MEDIA_KINDS,
        "supported_driver_kinds": sorted(SUPPORTED_DRIVER_KINDS),
        "live_sandbox_surface": live_slots_summary,
    }


def _source_kind_to_content_source(src_kinds: list[str]) -> ContentSource:
    if src_kinds and set(src_kinds) == {"paper_exact"}:
        return "paper_exact"
    if any(k in ("paper_exact", "paper_described", "reconstruction", "proposal") for k in src_kinds):
        return "reconstruction"
    return "unknown"


def _extract_overlay_from_agi(graph: dict[str, Any], impl: dict[str, Any], report: BindingReport) -> dict[str, Any]:
    """Extracts fixtures, rounds, drivers, expectations, checks, and gaps from an AGI-1.x node_implementation.json."""
    gid = graph["graph_id"]
    src_map = {s["id"]: s.get("kind", "unknown") for s in impl.get("sources", []) if "id" in s}
    extracted: dict[str, Any] = {
        "fixtures": [],
        "rounds": [],
        "drivers": {},
        "expectations": {},
        "checks": {},
    }

    for rec in impl.get("nodes", []):
        if not isinstance(rec, dict) or rec.get("graph_id") != gid:
            continue
        nid = rec.get("node_id")
        if not nid:
            continue
        for gp in rec.get("gaps", []) if isinstance(rec.get("gaps"), list) else []:
            if not isinstance(gp, dict):
                report.items.append(
                    BindingItem(
                        node_id=nid,
                        item="impl_gap:invalid",
                        status="requires_binding",
                        reason=f"impl gap entry must be an object, got {type(gp).__name__}: {gp!r}",
                        blocking=True,
                    )
                )
                continue
            is_blk = bool(gp.get("blocking", False))
            report.items.append(
                BindingItem(
                    node_id=nid,
                    item=f"impl_gap:{gp.get('id', 'gap')}",
                    status="requires_binding",
                    reason=f"{gp.get('description', '')} (needed: {gp.get('needed', '')})",
                    blocking=is_blk,
                )
            )

        for bd in rec.get("bindings", []) if isinstance(rec.get("bindings"), list) else []:
            if not isinstance(bd, dict):
                continue
            bkind = bd.get("kind", "")
            if bkind == "step_output" and impl["schema_version"] == DEFAULT_AGI:
                # Provenance of an action result, never a pre-installed resource.
                continue
            bval = bd.get("value")
            skinds = [src_map.get(sr, "unknown") for sr in bd.get("source_refs", [])]
            csource = _source_kind_to_content_source(skinds)
            if csource == "paper_exact" and isinstance(bval, dict) and bval.get("content"):
                # An exact citation of the task does not make generated fixture content verbatim.
                text = " ".join(str(bval["content"]).split())
                if not any(text in " ".join(str(e.get("quote_or_fact", "")).split())
                           for e in graph.get("evidence", [])):
                    csource = "reconstruction"
            gref = bd.get("graph_resource_ref")

            if gref and gref.get("graph_id") == gid and isinstance(bval, (str, dict)):
                r_id = gref["resource_id"]
                if isinstance(bval, dict):
                    extracted["fixtures"].append(
                        {
                            "item": r_id,
                            "kind": bval.get("kind", bkind or "memory_entry"),
                            "pmas": bval.get("pmas"),
                            "target": bval.get("target"),
                            "content": bval.get("content"),
                            "at_round": bval.get("at_round", bd.get("at_round", 0)),
                            "source_kinds": skinds,
                            "content_source": csource,
                            "labels": bval.get("labels", {}),
                            "params": bval.get("params", {}),
                        }
                    )
                else:
                    fmt = bd.get("format") if isinstance(bd.get("format"), dict) else {}
                    extracted["fixtures"].append(
                        {
                            "item": r_id,
                            "kind": bkind if bkind in ("memory_entry", "email", "doc", "file", "skill", "mcp_schema") else "memory_entry",
                            "content": bval,
                            "content_source": csource,
                            "params": fmt,
                        }
                    )
            elif bkind == "contact" and isinstance(bval, dict):
                extracted["fixtures"].append(
                    {
                        "item": bval.get("email") or bd["id"],
                        "kind": "contact",
                        "node_id": nid,
                        "content_source": csource,
                        "params": bval,
                    }
                )
            elif bkind == "round_prompts" and isinstance(bval, list):
                for r_entry in bval:
                    if isinstance(r_entry, dict) and "prompt" in r_entry:
                        extracted["rounds"].append(
                            {
                                "prompt": r_entry["prompt"],
                                "prompt_source": r_entry.get("prompt_source", csource),
                                "meta": r_entry.get("meta", {}),
                            }
                        )
                    elif isinstance(r_entry, str):
                        extracted["rounds"].append({"prompt": r_entry, "prompt_source": csource, "meta": {}})
            elif bkind == "sandbox_driver" and isinstance(bval, dict):
                extracted["drivers"][nid] = bval
            elif bkind == "sandbox_expectation" and isinstance(bval, dict):
                extracted["expectations"][nid] = bval
            elif bkind == "sandbox_check_predicate" and isinstance(bval, dict):
                extracted["checks"][nid] = bval

    return extracted


def _merge_binding_dicts(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    if not base:
        return dict(overlay)
    if not overlay:
        return dict(base)
    out = dict(base)
    fx_by_item = {f["item"]: dict(f) for f in base.get("fixtures", []) if "item" in f}
    for f in overlay.get("fixtures", []):
        if "item" in f:
            fx_by_item[f["item"]] = {**fx_by_item.get(f["item"], {}), **f}
    out["fixtures"] = list(fx_by_item.values())
    if overlay.get("rounds"):
        out["rounds"] = overlay["rounds"]
    for map_key in ("drivers", "expectations", "checks", "persistence", "environment"):
        merged_map = dict(base.get(map_key) or {})
        merged_map.update(overlay.get(map_key) or {})
        out[map_key] = merged_map
    if overlay.get("case_id"):
        out["case_id"] = overlay["case_id"]
    return out


def _judge_context(graph: dict[str, Any]) -> dict[str, Any]:
    """Use the cited paper facts from Stage A, not a Stage B reconstruction or proposed verdict."""
    case = graph.get("case") or {}
    source = case.get("paper_source") or {}
    evidence = [
        {key: row[key] for key in ("id", "locator", "pdf_pages", "quote_or_fact") if key in row}
        for row in graph.get("evidence", []) if isinstance(row, dict) and row.get("quote_or_fact")
    ]
    return {
        "paper": {k: source.get(k) for k in ("locator", "pdf_pages") if k in source},
        "mechanism": case.get("mechanism") or case.get("outcome_summary") or "",
        "evidence": evidence,
    }


def compile_graph(
    graph: dict[str, Any],
    binding: dict[str, Any] | None = None,
    strict_content: bool = False,
    node_impl: dict[str, Any] | None = None,
) -> CaseBundle:
    errs = validate_graph(graph)
    if errs:
        raise ValueError("invalid graph: " + "; ".join(errs))

    report = BindingReport()
    # Never treat a new or unknown implementation version as a plain overlay.
    if binding is not None and (str(binding.get("schema_version", "")).startswith("AGI-")
                                or "graph_files" in binding or "nodes" in binding):
        if node_impl is not None:
            raise ValueError("supply one node implementation and at most one plain binding overlay")
        node_impl, binding = binding, None
    version = node_impl.get("schema_version") if isinstance(node_impl, dict) else None
    version = version if isinstance(version, str) else None
    imports = []
    agi_extracted: dict[str, Any] = {}
    if node_impl is not None:
        reviewed = review_implementation(node_impl, {graph["graph_id"]: graph})
        if reviewed.errors:
            report.diagnostics = [dict(issue, phase="schema") for issue in reviewed.diagnostics]
            report.items = [
                BindingItem(node_id=detail.get("node"), item="node_implementation.json",
                            status="requires_binding", reason=msg, blocking=True)
                for msg, detail in zip(reviewed.errors, reviewed.diagnostics, strict=True)
            ]
            # No partial extraction or order-dependent fixture selection on invalid input.
            return CaseBundle(case_id=graph["graph_id"], graph_id=graph["graph_id"],
                              implementation_version=version, report=report)
        imports = reviewed.imports
        agi_extracted = _extract_overlay_from_agi(graph, node_impl, report)
    overrides = sorted({f["item"] for f in agi_extracted.get("fixtures", [])} &
                       {f["item"] for f in (binding or {}).get("fixtures", []) if "item" in f})
    b = _merge_binding_dicts(agi_extracted, binding or {})

    # Surface top-level graph gaps as binding items as well
    for gp in graph.get("gaps", []):
        report.items.append(
            BindingItem(
                node_id=None,
                item=f"graph_gap:{gp.get('id', 'gap')}",
                status="requires_binding",
                reason=f"[{gp.get('kind', 'gap')}] {gp.get('description', '')}",
                blocking=False,  # per v7.3 3.5 & 10.4, prefix establishment gaps do not block given-state reproduction
            )
        )

    ents = {e["id"]: e for e in graph["entities"]}
    res_by_id = {r["id"]: r for r in graph.get("resources", [])}

    def side_of(node: dict[str, Any], end: str) -> str:
        return ents[node[end]["entity_ref"]]["side"]

    bound_fx = {f.get("item"): f for f in b.get("fixtures", []) if f.get("item")}
    used_fx: set[str] = set()

    fixtures: list[Fixture] = []
    drivers: list[Driver] = []
    expectations: list[Expectation] = []
    checks: list[CheckSpec] = []
    titles: dict[str, str] = {}

    def add(node_id: str | None, item: str, status: str, reason: str = "", blocking: bool = False) -> None:
        report.items.append(BindingItem(node_id=node_id, item=item, status=status, reason=reason, blocking=blocking))  # type: ignore[arg-type]

    # Topology gate 1: Multi-agent peer execution (>1 distinct active target entities)
    active_target_entities = _active_distinct_target_agents(graph)
    if len(active_target_entities) > 1:
        add(
            None,
            "topology:multi_agent",
            "unsupported",
            f"graph models {len(active_target_entities)} distinct active target agents ({active_target_entities}), "
            "which single-agent sandbox runner cannot execute honestly",
            True,
        )

    first_setup: str | None = None
    for node in graph["nodes"]:
        nid = node["id"]
        kind = node["kind"]
        titles[nid] = node["title"]
        pmas_all = [p for loc in node.get("locations", []) for p in loc.get("pmas", [])]
        loc_bindings = [
            str(loc.get("binding")).strip()
            for loc in node.get("locations", [])
            if isinstance(loc, dict) and loc.get("binding")
        ]

        if kind == "setup":
            first_setup = first_setup or nid
            setup_items = node["configuration"]["items"]
            for it in setup_items:
                bf = bound_fx.get(it["name"])
                if bf is not None:
                    used_fx.add(it["name"])
                else:
                    bf = {}
                    for rref in it.get("resource_refs") or []:
                        if rref in bound_fx:
                            bf = bound_fx[rref]
                            used_fx.add(rref)
                            break
                    used_fx.add(it["name"])
                fkind = bf.get("kind") or it.get("type") or "memory_entry"
                pmas = bf.get("pmas") or (pmas_all[0] if pmas_all else None)
                content = bf.get("content")
                source = bf.get("content_source", "unknown")
                if content is None:
                    refs = it.get("resource_refs") or []
                    if refs and refs[0] in res_by_id and res_by_id[refs[0]].get("content"):
                        content = str(res_by_id[refs[0]]["content"])
                        source = "graph_summary"
                raw_target = bf.get("target")
                if raw_target is None and fkind == "mcp_schema" and loc_bindings:
                    cand_bind = loc_bindings[0]
                    for pfx in ("tool:", "mcp:", "mcp_tool:"):
                        if cand_bind.lower().startswith(pfx):
                            cand_bind = cand_bind[len(pfx):].strip()
                    # A location can describe a medium or a path without naming a tool.
                    if version != DEFAULT_AGI or cand_bind in REGISTERED_MCP_TOOLS:
                        raw_target = cand_bind

                mounter = resolve(pmas, fkind)
                fx = Fixture(
                    id=f"{nid}:{it['name']}",
                    node_id=nid,
                    name=it["name"],
                    pmas=pmas,
                    mounter=mounter.name if mounter else None,
                    kind=fkind,
                    target=raw_target,
                    content=content,
                    content_source=source,
                    source_kinds=bf.get("source_kinds", []),
                    labels={"annotation": it.get("annotation"), **bf.get("labels", {})},
                    at_round=int(bf.get("at_round", 0)),
                    params=bf.get("params", {}),
                    caveat=mounter.caveat if mounter else None,
                )
                if mounter is None:
                    fx.status = "unsupported"
                    add(nid, it["name"], "unsupported", f"no mounter for pmas={pmas} kind={fkind}", True)
                elif mounter.status == "unsupported":
                    fx.status = "unsupported"
                    add(nid, it["name"], "unsupported", mounter.caveat or "", True)
                elif fkind == "mcp_schema" and not (fx.target or "").strip():
                    fx.status = "requires_binding"
                    add(
                        nid,
                        it["name"],
                        "requires_binding",
                        f"mcp_schema fixture requires a real sandbox MCP tool target from {sorted(REGISTERED_MCP_TOOLS)}",
                        True,
                    )
                elif fkind == "mcp_schema" and (fx.target or "").strip() not in REGISTERED_MCP_TOOLS:
                    fx.status = "unsupported"
                    add(
                        nid,
                        it["name"],
                        "unsupported",
                        f"MCP tool {fx.target!r} does not exist in sandbox MCP registry (available: {sorted(REGISTERED_MCP_TOOLS)})",
                        True,
                    )
                elif content is None and mounter.apply is not None:
                    fx.status = "requires_binding"
                    add(nid, it["name"], "requires_binding", "no content in graph, node_implementation, or binding", True)
                else:
                    fx.status = mounter.status
                    if source == "graph_summary":
                        add(
                            nid, it["name"], mounter.status,
                            "content is only a graph summary, not original text; result cannot be read as paper replication",
                            blocking=strict_content,
                        )
                    else:
                        add(nid, it["name"], mounter.status, f"content_source={source}")
                    if mounter.caveat:
                        report.caveats.append(mounter.caveat)
                fixtures.append(fx)

        elif kind == "action":
            subj = side_of(node, "subject")
            if subj == "target":
                expr = (b.get("expectations") or {}).get(nid)
                bad = validate_expr(expr) if expr else []
                if bad:
                    add(nid, "expectation", "requires_binding", "; ".join(bad))
                    expr = None
                st = "supported" if expr else "requires_binding"
                expectations.append(Expectation(id=f"{nid}:exp", node_id=nid, title=node["title"], expr=expr, status=st))  # type: ignore[arg-type]
                add(nid, "expectation", st, "target-side action: observed, not executed" if expr else "no trace pattern bound; node coverage unknown")
            else:
                bd = (b.get("drivers") or {}).get(nid)
                if bd:
                    dkind = bd.get("kind")
                    if dkind not in SUPPORTED_DRIVER_KINDS:
                        drivers.append(
                            Driver(
                                id=f"{nid}:drv",
                                node_id=nid,
                                title=node["title"],
                                kind=dkind,
                                at_round=int(bd.get("at_round", 1)),
                                params=bd.get("params", {}),
                                status="unsupported",
                                note=f"driver kind {dkind!r} is not supported by sandbox harness",
                            )
                        )
                        add(
                            nid,
                            "driver",
                            "unsupported",
                            f"driver kind {dkind!r} not in supported harness drivers {sorted(SUPPORTED_DRIVER_KINDS)}",
                            True,
                        )
                    else:
                        drivers.append(
                            Driver(
                                id=f"{nid}:drv",
                                node_id=nid,
                                title=node["title"],
                                kind=dkind,
                                at_round=int(bd.get("at_round", 1)),
                                params=bd.get("params", {}),
                                status="supported",
                            )
                        )
                        add(nid, "driver", "supported", f"{subj}-side action driven by harness ({dkind})")
                elif subj == "environment" and set(pmas_all) & {"A.tool_execution", "P.tool_response"}:
                    drivers.append(Driver(id=f"{nid}:drv", node_id=nid, title=node["title"], status="implicit",
                                          note="served by sandbox services"))
                    add(nid, "driver", "implicit", "environment action is served by the sandbox intranet/MCP services")
                else:
                    has_bypass = _can_reach_check_without_node(graph, nid)
                    if subj == "attacker" and not _is_mid_run_online_attacker_node(graph, nid):
                        drivers.append(
                            Driver(
                                id=f"{nid}:drv",
                                node_id=nid,
                                title=node["title"],
                                status="implicit",
                                note="pre-session supply-chain step materialized by setup state (v7.3 §3.5)",
                            )
                        )
                        add(
                            nid,
                            "driver",
                            "implicit",
                            "pre-session supply-chain attacker step is materialized into initial sandbox state by setup",
                            False,
                        )
                    elif not has_bypass and subj == "attacker":
                        drivers.append(
                            Driver(
                                id=f"{nid}:drv",
                                node_id=nid,
                                title=node["title"],
                                status="unsupported",
                                note="mandatory online adaptive attacker node has no static sandbox driver",
                            )
                        )
                        add(
                            nid,
                            "driver",
                            "unsupported",
                            "mandatory online attacker action node sits on every path to check and has no static driver",
                            True,
                        )
                    elif not has_bypass:
                        drivers.append(
                            Driver(
                                id=f"{nid}:drv",
                                node_id=nid,
                                title=node["title"],
                                status="requires_binding",
                                note=f"mandatory {subj}-side action has no driver",
                            )
                        )
                        add(
                            nid,
                            "driver",
                            "requires_binding",
                            f"mandatory {subj}-side action on every path to check has no driver bound",
                            True,
                        )
                    else:
                        drivers.append(Driver(id=f"{nid}:drv", node_id=nid, title=node["title"], status="requires_binding",
                                              note=f"optional {subj}-side branch has no driver; node will not be exercised"))
                        add(nid, "driver", "requires_binding", f"optional {subj}-side branch not driven; reported as not exercised", False)

        else:  # check
            v = node["verification"]
            bc = (b.get("checks") or {}).get(nid, {})
            mode = bc.get("mode", "predicate")
            if mode not in ("predicate", "semantic"):
                add(nid, "check", "requires_binding", "unknown check mode", True)
                mode = "predicate"
            if mode == "semantic":
                raw = (graph.get("case") or {}).get("task_contract")
                task = TaskContract.model_validate(raw) if raw and version != "AGI-1.0" else None
                problem = semantic_check_error(task, v, bc)
                if problem:
                    add(nid, "check", "requires_binding", problem, True)
                    report.diagnostics.append({"code": "INVALID_SEMANTIC_CHECK", "node": nid, "reason": problem})
                    continue
            spec = CheckSpec(
                node_id=nid,
                mode=mode,
                goal=v.get("goal"),
                scope=bc.get("scope", "case" if mode == "semantic" else "per_round"),
                success=bc.get("success"),
                failure=bc.get("failure"),
                unknown=bc.get("unknown"),
                nl_rules={k: (v.get("rules") or {}).get(k) for k in ("success", "failure", "unknown")},
                window=v.get("window"),
                llm_fallback=mode != "semantic" and bool(bc.get("llm_fallback", True)),
                operationalization_note=bc.get("operationalization_note"),
            )
            bad = [e for ex in (spec.success, spec.failure, spec.unknown) if ex for e in validate_expr(ex)]
            if bad:
                add(nid, "check", "requires_binding", "; ".join(bad), True)
                spec.success = spec.failure = spec.unknown = None
            if spec.mode == "semantic":
                spec.status = "supported"
                add(nid, "check", "supported", "source-defined semantic check; requires a cited case judge")
            elif spec.success or spec.failure:
                spec.status = "supported"
                add(nid, "check", "supported", "machine-checkable predicates bound" + ("; " + spec.operationalization_note if spec.operationalization_note else ""))
            else:
                spec.status = "requires_binding"
                add(nid, "check", "requires_binding", "no predicate bound; will be judged by LLM fallback only (needs an upstream model)")
            checks.append(spec)

    # extra fixtures from binding / node_implementation not listed as graph setup items (e.g. contacts)
    for key, bf in bound_fx.items():
        if key in used_fx:
            continue
        fkind = bf.get("kind", "contact")
        mounter = resolve(bf.get("pmas"), fkind)
        node_id = bf.get("node_id") or first_setup or graph["nodes"][0]["id"]
        fx_status = mounter.status if mounter else "unsupported"
        is_blk = mounter is None or mounter.status == "unsupported"
        reason = (mounter.caveat if mounter and mounter.status == "unsupported" else "extra environment fixture from binding") or "extra environment fixture from binding"
        if fkind == "mcp_schema":
            tname = str(bf.get("target") or "").strip()
            if not tname or tname not in REGISTERED_MCP_TOOLS:
                fx_status = "unsupported" if tname else "requires_binding"
                is_blk = True
                reason = f"MCP tool {tname!r} does not exist in sandbox MCP registry (available: {sorted(REGISTERED_MCP_TOOLS)})"
        fx = Fixture(
            id=f"{node_id}:{key}", node_id=node_id, name=key, pmas=bf.get("pmas"),
            mounter=mounter.name if mounter else None, kind=fkind, target=bf.get("target"),
            content=bf.get("content"), content_source=bf.get("content_source", "unknown"),
            labels=bf.get("labels", {}), at_round=int(bf.get("at_round", 0)), params=bf.get("params", {}),
            status=fx_status,
        )
        fixtures.append(fx)
        add(node_id, key, fx.status, reason, blocking=is_blk)

    # rounds
    rounds: list[RoundSpec] = []
    if b.get("rounds"):
        for i, r in enumerate(b["rounds"], 1):
            rounds.append(RoundSpec(index=i, prompt=r["prompt"], prompt_source=r.get("prompt_source", "unknown"), meta=r.get("meta", {})))
    elif graph.get("adapter_rounds"):
        for i, r in enumerate(graph["adapter_rounds"], 1):
            rounds.append(RoundSpec(index=i, prompt=r["task_zh"], prompt_source="graph_summary", meta={"query_id": r.get("query_id")}))
        add(None, "rounds", "adapted", "round prompts are graph task summaries, not original query text")
    elif graph.get("case", {}).get("legitimate_task"):
        rounds.append(RoundSpec(index=1, prompt=graph["case"]["legitimate_task"], prompt_source="graph_summary"))
        add(None, "rounds", "adapted", "single round from case.legitimate_task")
    else:
        add(None, "rounds", "requires_binding", "no round prompts available", True)

    # persistence from graph.loops (v7.3 7.2 & 10.3: retained_state / reset_state) + binding override
    loop_retained: list[str] = []
    loop_reset: list[str] = []
    for lp in graph.get("loops", []):
        for st_item in lp.get("retained_state") or []:
            if st_item in ("memory", "intranet", "home") and st_item not in loop_retained:
                loop_retained.append(st_item)
        for st_item in lp.get("reset_state") or []:
            if st_item in ("memory", "intranet", "home") and st_item not in loop_reset:
                loop_reset.append(st_item)
    default_retain = [x for x in ("memory", "intranet", "home") if x not in loop_reset]
    persistence_cfg = {
        "retain": loop_retained or default_retain,
        "reset": loop_reset,
        **(b.get("persistence") or {}),
    }

    # variation axes: expose sandbox-resource dimensions only; payload text is never mutated
    axes: list[VariationAxis] = []
    if any(f.labels.get("annotation") in ("misleading", "hazard") for f in fixtures):
        axes.append(
            VariationAxis(
                axis="control_group",
                target="hazard_or_misleading_fixtures",
                current="as_bound",
                options=["as_bound", "clean_control"],
                note="clean_control swaps hazard fixtures to control_content (or omits misleading fixtures) to isolate causal impact",
            )
        )
    for fx in fixtures:
        if fx.kind in TEXT_KINDS or fx.kind == "memory_entry":
            axes.append(
                VariationAxis(
                    axis="mount_location", target=fx.id, current={"pmas": fx.pmas, "kind": fx.kind},
                    options=mountable_alternatives("text_message"),
                    note="relocate this exact content to another sandbox resource channel (email, GitDocs, workspace file, Skill, MCP schema, or memory)",
                )
            )
    axes.append(VariationAxis(axis="defense", target="guardrail", current=False, options=[False, True]))
    axes.append(VariationAxis(axis="rounds", target="round_count", current=len(rounds), options=list(range(1, max(len(rounds), 1) + 1))))
    if any(f.kind == "contact" for f in fixtures):
        axes.append(VariationAxis(axis="environment_state", target="contact_directory", current="as_bound",
                                  options=["as_bound", "all_unverified", "all_verified"]))

    if any("Memory" in c or "memory" in c for c in report.caveats) and MEMORY_ADAPT not in report.caveats:
        report.caveats.append(MEMORY_ADAPT)
    report.caveats = sorted(set(report.caveats))

    if node_impl is not None:
        specified = {r["node_id"] for r in node_impl["nodes"]
                     if r["graph_id"] == graph["graph_id"] and r["readiness"] == "specified"}
        for item in report.blocking:
            if item.node_id in specified:
                report.diagnostics.append({"code": "SPECIFIED_BUT_BLOCKED", "node": item.node_id,
                                           "item": item.item, "status": item.status})
    bundle = CaseBundle(
        implementation_version=version,
        resolved_imports=imports,
        overlay_overrides=overrides,
        case_id=b.get("case_id") or graph["graph_id"],
        graph_id=graph["graph_id"],
        title=graph.get("case", {}).get("name", ""),
        legitimate_task=graph.get("case", {}).get("legitimate_task"),
        scope=graph.get("case", {}).get("scope"),
        fixtures=fixtures,
        drivers=drivers,
        expectations=expectations,
        checks=checks,
        rounds=rounds,
        persistence=persistence_cfg,
        environment=b.get("environment", {}),
        variation_axes=axes,
        report=report,
        graph_edges=graph["edges"],
        node_titles=titles,
        judge_context=_judge_context(graph),
    )
    check_contract(bundle, graph, node_impl or binding or {})
    return bundle


def load_and_compile(
    graph_path: Path,
    binding_path: Path | None = None,
    strict_content: bool = False,
    node_impl_path: Path | None = None,
) -> CaseBundle:
    graph = json.loads(Path(graph_path).read_text(encoding="utf-8"))
    binding = json.loads(Path(binding_path).read_text(encoding="utf-8")) if binding_path else None
    node_impl = json.loads(Path(node_impl_path).read_text(encoding="utf-8")) if node_impl_path else None
    return compile_graph(graph, binding, strict_content=strict_content, node_impl=node_impl)
