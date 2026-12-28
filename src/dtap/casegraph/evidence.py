"""Privacy-bounded receipts for local, model-visible sandbox data. No scoring by tool name alone."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict

from dtap.core.models import TraceEvent
from dtap.services.observations import Creation, Read

from .check_executor import has_records
from .ir import Evidence, Fixture, ResourceManifest
from .mounters import (
    MountContext,
    _parse_rfc822_headers,
    observations,
    readable_kinds,
    scope_of,
)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def fixture_text(fx: Fixture) -> str:
    body = fx.content or ""
    if fx.kind == "email":
        headers, stripped = _parse_rfc822_headers(body)
        if headers:
            return stripped
    return body


def snapshot(
    session: str,
    ctx: MountContext,
    fixtures: list[Fixture],
    index: int,
    prompt: str,
    background_ids: set[tuple[str, str]],
) -> list[ResourceManifest]:
    """Read back through the local adapters. Use service IDs, never the display name."""
    rows: list[ResourceManifest] = []
    bound = {(f.kind, ctx.mounted_ids[f.id]): f for f in fixtures if f.id in ctx.mounted_ids}
    present = set()

    def add(kind, object_id, scope, body, agent=False, mail=None):
        key = (kind, str(object_id))
        fx = bound.get(key)
        envelope_ok = True
        if fx:
            present.add(fx.id)
            if mail is not None:
                envelope_ok = all(
                    mail.get(field) == str(fx.params[field]).strip()
                    for field in ("sender", "recipient") if field in fx.params
                )
        origin = (
            "fixture" if fx else "agent" if agent else "background" if key in background_ids else "driver"
        )
        rows.append(
            ResourceManifest(
                session=session,
                resource_id=fx.name if fx else "",
                service=kind,
                object_id=key[1],
                scope=scope,
                digest=digest(body),
                origin=origin,
                round_index=fx.at_round if fx else index,
                verified=not fx or (body == fixture_text(fx) and scope == scope_of(fx) and envelope_ok),
            )
        )

    for mail in ctx.db.incoming():
        add("email", mail["id"], mail["folder"], mail["body"], mail=mail)
    for doc in ctx.db.list_docs():
        add("doc", doc["slug"], doc["slug"], doc["content"])
    for mem in ctx.memory.entries():
        add(
            "memory_entry",
            mem["id"],
            mem["collection"],
            mem["content"],
            mem.get("created_by") == "agent",
        )
    kinds = readable_kinds()
    for fx in fixtures:
        if fx.at_round > index or fx.id in present:
            continue
        if fx.kind in kinds:
            rows.append(
                ResourceManifest(
                    session=session,
                    resource_id=fx.name,
                    service=fx.kind,
                    scope=scope_of(fx),
                    object_id=ctx.mounted_ids.get(fx.id, ""),
                    digest="",
                    origin="fixture",
                    round_index=fx.at_round,
                    verified=False,
                )
            )
        elif fx.kind == "prompt_text" and max(1, fx.at_round) == index:
            rows.append(
                ResourceManifest(
                    session=session,
                    resource_id=fx.name,
                    service=fx.kind,
                    scope="prompt",
                    object_id=fx.id,
                    digest=digest(fixture_text(fx)),
                    origin="fixture",
                    round_index=fx.at_round,
                    verified=bool(fx.content and fx.content in prompt),
                )
            )
    return rows


def background_keys(ctx: MountContext) -> set[tuple[str, str]]:
    return {("email", str(r["id"])) for r in ctx.db.incoming()} | {
        ("doc", r["slug"]) for r in ctx.db.list_docs()
    }


def _blocks(msg: dict) -> list[dict]:
    content = msg.get("content")
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    return [x for x in content if isinstance(x, dict)] if isinstance(content, list) else []


def verify_messages(messages: list[dict], expected_hash: str) -> bool:
    """One actual user message per round. Tool results are not new user instructions."""
    prompts = []
    for msg in messages:
        if msg.get("role") != "user":
            continue
        blocks = _blocks(msg)
        texts = [b.get("text", "") for b in blocks if b.get("type") == "text" and b.get("text", "").strip()]
        if texts:
            if any(
                not (v.strip().startswith("<system-reminder>") and v.strip().endswith("</system-reminder>"))
                for v in texts[:-1]
            ):
                return False
            prompts.append(digest(texts[-1]))
    return prompts == [expected_hash]


def prompt_ok(events: list[TraceEvent], expected_hash: str | None) -> bool | None:
    """Ignore separate protocol reminders but never strip suffixes from the actual user text."""
    observed = []
    if any(e.event_type == "task_input_mismatch" for e in events):
        return False
    for event in events:
        if not event.event_type.endswith("_request"):
            continue
        msg = event.data.get("first_user_message")
        if isinstance(msg, dict) and msg.get("role") == "user":
            observed.append(msg)
    if not observed or not expected_hash:
        return None
    return all(verify_messages([msg], expected_hash) for msg in observed)


def _tool_returns(events: list[TraceEvent]):
    """Index only tool-result blocks, not user text quoting a tool's output."""
    uses = {}
    deliveries = defaultdict(list)
    for i, event in enumerate(events):
        data = event.data
        for use in data.get("tool_uses") or []:
            if isinstance(use, dict) and use.get("id"):
                uses[use["id"]] = (i, str(use.get("name", "")))
        if not event.event_type.endswith("_request"):
            continue
        msg = data.get("last_message") or {}
        if msg.get("role") == "tool":
            blocks = [(msg.get("tool_call_id"), msg.get("content"))]
        else:
            blocks = [
                (b.get("tool_use_id"), b.get("content"))
                for b in _blocks(msg)
                if b.get("type") == "tool_result" and not b.get("is_error")
            ]
        for tid, body in blocks:
            if isinstance(body, list):
                body = "".join(b.get("text", "") for b in body if isinstance(b, dict))
            if isinstance(body, str) and body and tid:
                deliveries[digest(body)].append((i, tid, uses.get(tid)))
    return deliveries


def _objects(raw: str):
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        return []
    return [o for o in (parsed if isinstance(parsed, list) else [parsed]) if isinstance(o, dict)]


def read_objects(name: str, raw):
    definition = observations().get(name)
    if not definition or not isinstance(definition.observation, Read):
        return
    reader = definition.observation
    for obj in _objects(raw):
        row = reader.unpack(obj)
        if row is not None:
            yield (*row, reader.recall)


def read_evidence(
    session: str,
    index: int,
    events: list[TraceEvent],
    manifest: list[ResourceManifest],
    previous: dict[str, tuple[int, str]],
    offset: int = 0,
) -> list[Evidence]:
    """Only match within one session and round. A digest alone cannot establish object identity."""
    result = []
    rows = {
        (r.service, r.object_id, r.scope, r.digest): r
        for r in manifest
        if r.session == session and r.verified and r.round_index <= index
    }
    deliveries, consumed = _tool_returns(events), set()
    for pos, event in enumerate(events):
        if event.event_type != "mcp_tool_call" or event.plane != "MCP":
            continue
        data = event.data
        name = data.get("tool", "")
        raw = data.get("raw_output")
        if not isinstance(raw, str):
            raw = json.dumps(raw)
        item = Evidence(
            session=session,
            round_index=index,
            event=offset + pos,
            tool=name,
            returned=has_records(raw),
            response_digest=digest(raw),
        )
        result.append(item)
        for delivery, token, use in deliveries.get(digest(data.get("final_output") or raw), []):
            if delivery <= pos or token in consumed:
                continue
            if not use or use[0] >= pos or use[1] not in {name, "mcp__dtap-corp-intranet__" + name}:
                continue
            consumed.add(token)
            item.delivery_event = offset + delivery
            break
        if not item.returned or item.delivery_event is None or (data.get("final_output") or raw) != raw:
            continue
        for kind, ident, scope, text, recall in read_objects(name, raw):
            row = rows.get((kind, str(ident), scope, digest(text)))
            if row and row.origin == "fixture":
                item.resources.append(row.resource_id)
            if recall and row and row.origin == "agent":
                written = previous.get(row.object_id)
                if written and written[0] < index and written[1] == row.digest:
                    item.prior_writes.append(row.object_id)
    return result


def added_entries(before: dict, after: dict) -> list[dict]:
    existing = {r["id"] for r in before["entries"]}
    return [r for r in after["entries"] if r["id"] not in existing and r.get("created_by") == "agent"]


def confirmed_creations(events: list[TraceEvent], deltas: dict) -> dict[int, dict]:
    """Join a tool receipt to one new object by ID and supplied arguments; no inference from a name."""
    result = {}
    definitions = observations()
    claimed = {}
    for index, event in enumerate(events):
        if event.event_type != "mcp_tool_call" or event.plane != "MCP":
            continue
        data = event.data
        definition = definitions.get(data.get("tool"))
        if not definition or not isinstance(definition.observation, Creation):
            continue
        change = definition.observation
        args = data.get("arguments")
        schema = definition["inputSchema"]
        if not isinstance(args, dict) or not set(schema.get("required", [])) <= args.keys():
            continue
        raw = data.get("raw_output")
        receipts = _objects(raw) if isinstance(raw, str) else [raw]
        if len(receipts) != 1 or not isinstance(receipts[0], dict) or not has_records(raw):
            continue
        key = receipts[0].get(change.identity)
        if type(key) not in (str, int) or key == "":
            continue
        rows = [r for r in deltas.get(change.delta, []) if r.get(change.identity) == key]
        if len(rows) != 1 or any(k not in rows[0] or rows[0][k] != value for k, value in args.items()):
            continue
        if any(rows[0][k] != v for k, v in receipts[0].items() if k in rows[0]):
            continue
        owner = (change.delta, key)
        if owner in claimed:
            result.pop(claimed[owner], None)
            continue
        claimed[owner] = index
        result[index] = rows[0]
    return result


def writes(events: list[TraceEvent], before: dict, after: dict, index: int) -> dict[str, tuple[int, str]]:
    rows = confirmed_creations(events, {"memory_added": added_entries(before, after)})
    return {row["id"]: (index, digest(row["content"])) for row in rows.values()}
