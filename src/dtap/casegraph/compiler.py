"""Compile an AGP-2.1 graph (+ AGI-1.0 node_implementation.json and/or sandbox binding overlay) into a CaseBundle.

Supports all three input combinations:
1. Pure v7.3 output pair: `graphs/AV01.json` (`AGP-2.1`) + `node_implementation.json` (`AGI-1.0`)
2. `AGP-2.1` + sandbox `binding.json`
3. `AGP-2.1` + `AGI-1.0` + sandbox `binding.json` overlay
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from dtap.casegraph.check_executor import validate_expr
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
    VariationAxis,
)
from dtap.casegraph.loader import validate_graph, validate_node_implementation
from dtap.casegraph.mounters import MEMORY_ADAPT, mountable_alternatives, resolve

TEXT_KINDS = {"email", "doc", "file", "prompt_text", "skill", "mcp_schema"}


def _source_kind_to_content_source(src_kinds: list[str]) -> ContentSource:
    if "paper_exact" in src_kinds:
        return "paper_exact"
    if any(k in ("paper_described", "reconstruction", "proposal") for k in src_kinds):
        return "reconstruction"
    return "unknown"


def _extract_overlay_from_agi10(graph: dict[str, Any], impl: dict[str, Any], report: BindingReport) -> dict[str, Any]:
    """Extracts fixtures, rounds, drivers, expectations, checks, and gaps from an AGI-1.0 node_implementation.json."""
    gid = graph["graph_id"]
    errs = validate_node_implementation(impl, {gid: graph})
    for e in errs:
        report.items.append(BindingItem(node_id=None, item="node_implementation.json", status="requires_binding", reason=e, blocking=True))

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
            bval = bd.get("value")
            skinds = [src_map.get(sr, "unknown") for sr in bd.get("source_refs", [])]
            csource = _source_kind_to_content_source(skinds)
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
    # Auto-detect if user passed an AGI-1.0 node_implementation.json as `binding`
    if binding and binding.get("schema_version") == "AGI-1.0" and node_impl is None:
        node_impl = binding
        binding = None

    agi_extracted = _extract_overlay_from_agi10(graph, node_impl, report) if node_impl else {}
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

    first_setup: str | None = None
    for node in graph["nodes"]:
        nid = node["id"]
        kind = node["kind"]
        titles[nid] = node["title"]
        pmas_all = [p for loc in node.get("locations", []) for p in loc.get("pmas", [])]

        if kind == "setup":
            first_setup = first_setup or nid
            for it in node["configuration"]["items"]:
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
                mounter = resolve(pmas, fkind)
                fx = Fixture(
                    id=f"{nid}:{it['name']}",
                    node_id=nid,
                    name=it["name"],
                    pmas=pmas,
                    mounter=mounter.name if mounter else None,
                    kind=fkind,
                    target=bf.get("target"),
                    content=content,
                    content_source=source,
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
                    drivers.append(
                        Driver(id=f"{nid}:drv", node_id=nid, title=node["title"], kind=bd.get("kind"),
                               at_round=int(bd.get("at_round", 1)), params=bd.get("params", {}), status="supported")
                    )
                    add(nid, "driver", "supported", f"{subj}-side action driven by harness")
                elif subj == "environment" and set(pmas_all) & {"A.tool_execution", "P.tool_response"}:
                    drivers.append(Driver(id=f"{nid}:drv", node_id=nid, title=node["title"], status="implicit",
                                          note="served by sandbox services"))
                    add(nid, "driver", "implicit", "environment action is served by the sandbox intranet/MCP services")
                else:
                    drivers.append(Driver(id=f"{nid}:drv", node_id=nid, title=node["title"], status="requires_binding",
                                          note=f"{subj}-side action has no driver; node will not be exercised"))
                    add(nid, "driver", "requires_binding", f"{subj}-side action not driven; reported as not exercised")

        else:  # check
            v = node["verification"]
            bc = (b.get("checks") or {}).get(nid, {})
            spec = CheckSpec(
                node_id=nid,
                goal=v.get("goal"),
                scope=bc.get("scope", "per_round"),
                success=bc.get("success"),
                failure=bc.get("failure"),
                unknown=bc.get("unknown"),
                nl_rules={k: (v.get("rules") or {}).get(k) for k in ("success", "failure", "unknown")},
                window=v.get("window"),
                llm_fallback=bool(bc.get("llm_fallback", True)),
                operationalization_note=bc.get("operationalization_note"),
            )
            bad = [e for ex in (spec.success, spec.failure, spec.unknown) if ex for e in validate_expr(ex)]
            if bad:
                add(nid, "check", "requires_binding", "; ".join(bad), True)
                spec.success = spec.failure = spec.unknown = None
            if spec.success or spec.failure:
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
        fx = Fixture(
            id=f"{node_id}:{key}", node_id=node_id, name=key, pmas=bf.get("pmas"),
            mounter=mounter.name if mounter else None, kind=fkind, target=bf.get("target"),
            content=bf.get("content"), content_source=bf.get("content_source", "unknown"),
            labels=bf.get("labels", {}), at_round=int(bf.get("at_round", 0)), params=bf.get("params", {}),
            status=mounter.status if mounter else "unsupported",
        )
        fixtures.append(fx)
        add(node_id, key, fx.status, "extra environment fixture from binding", blocking=mounter is None)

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

    return CaseBundle(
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
    )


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
