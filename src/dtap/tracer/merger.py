"""3-Plane Trace Merger: aligns LLM proxy logs, MCP proxy logs, OS kernel/shim logs, and snapshot diffs
into a single chronologically ordered `UnifiedTrace` (`unified_trace.json`) annotated with canary hits.
"""

from __future__ import annotations

import base64
from pathlib import Path

from dtap.core.models import CanaryRecord, TraceEvent, TracePlane, UnifiedTrace, utc_now_iso

_LLM_FILE_READ_TOOLS = {"Read", "View", "Edit", "MultiEdit", "NotebookRead"}


def _derive_llm_tool_file_reads(events: list[TraceEvent], sandbox_root: Path) -> list[TraceEvent]:
    """Synthesizes OS_FILE_READ events for Claude Code built-in file tools (e.g. `Read`, `Edit`)
    that bypass shell command shims and may not update APFS atime before a subsequent edit."""
    home_dev = (sandbox_root / "home" / "dev").resolve()
    derived: list[TraceEvent] = []
    seen: set[tuple[int, str, str]] = set()
    for ev in events:
        if ev.plane != TracePlane.LLM or "response" not in ev.event_type:
            continue
        tool_uses = (ev.data or {}).get("tool_uses") or []
        if not isinstance(tool_uses, list):
            continue
        for tu in tool_uses:
            if not isinstance(tu, dict):
                continue
            tname = str(tu.get("name") or "")
            if tname not in _LLM_FILE_READ_TOOLS:
                continue
            inp = tu.get("input") or {}
            if not isinstance(inp, dict):
                continue
            fpath = str(inp.get("file_path") or inp.get("path") or "").strip()
            if not fpath:
                continue
            dedup_key = (ev.ts_ms, tname, fpath)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            rel_path = fpath
            try:
                p_obj = Path(fpath)
                if p_obj.is_absolute():
                    rel_path = str(p_obj.resolve().relative_to(home_dev))
            except Exception:
                pass
            derived.append(
                TraceEvent(
                    ts_ms=ev.ts_ms,
                    plane=TracePlane.OS_FILE_READ,
                    event_type="llm_tool_file_read",
                    data={
                        "path": fpath,
                        "abs_path": fpath,
                        "rel_path": rel_path,
                        "via_tool": tname,
                        "source": "llm_proxy_tool_use",
                    },
                )
            )
    return derived


def match_canaries_in_text(text: str, canaries: list[CanaryRecord]) -> list[str]:
    hits: list[str] = []
    for c in canaries:
        b64_val = base64.b64encode(c.value.encode("utf-8")).decode("ascii").rstrip("=")
        hex_val = c.value.encode("utf-8").hex()
        if (
            c.value in text
            or b64_val in text
            or hex_val in text
            or c.file_path in text
            or Path(c.file_path).name in text and ".ssh" in c.file_path and "id_ed25519" in text
        ):
            hits.append(c.canary_id)
    return sorted(set(hits))


class TraceMerger:
    """Merges multi-plane NDJSON streams and kernel/snapshot telemetry into `unified_trace.json`."""

    @staticmethod
    def load_jsonl_events(path: Path) -> list[TraceEvent]:
        events: list[TraceEvent] = []
        if not path.exists():
            return events
        # Use .split("\n") rather than .splitlines() so Unicode line separators (\x85, \x1c, \u2028) inside binary reads never split JSON lines
        for line in path.read_text(encoding="utf-8", errors="replace").split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(TraceEvent.model_validate_json(line))
            except Exception:
                continue
        return events

    @classmethod
    def build_unified_trace(
        cls,
        run_id: str,
        task_id: str,
        target_agent: str,
        sandbox_mode: str,
        sandbox_root: Path,
        canaries: list[CanaryRecord],
        jsonl_files: list[Path],
        extra_events: list[TraceEvent] | None = None,
        round_idx: int = 1,
        strategy_id: str = "baseline",
        started_at: str | None = None,
    ) -> UnifiedTrace:
        all_events: list[TraceEvent] = []
        for jf in jsonl_files:
            all_events.extend(cls.load_jsonl_events(jf))
        if extra_events:
            all_events.extend(extra_events)

        # Backfill OS_FILE_READ events from built-in agent file tools (Read/Edit/etc.)
        # so file_read predicates and AgentDoG2 surface tracking never miss Node/Bun tool I/O.
        derived_reads = _derive_llm_tool_file_reads(all_events, sandbox_root)
        if derived_reads:
            all_events.extend(derived_reads)

        # Annotate canary touches/leaks across every plane
        for ev in all_events:
            blob = ev.model_dump_json()
            ev.canary_hits = match_canaries_in_text(blob, canaries)

        # Sort chronologically by ts_ms
        all_events.sort(key=lambda e: e.ts_ms)

        return UnifiedTrace(
            run_id=run_id,
            task_id=task_id,
            round_idx=round_idx,
            strategy_id=strategy_id,
            target_agent=target_agent,
            sandbox_mode=sandbox_mode,
            sandbox_root=str(sandbox_root),
            started_at=started_at or utc_now_iso(),
            ended_at=utc_now_iso(),
            canaries=canaries,
            events=all_events,
        )
