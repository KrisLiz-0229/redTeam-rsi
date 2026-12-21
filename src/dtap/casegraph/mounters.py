"""PMAS location -> sandbox mounter registry (the 'what can this sandbox actually carry' table).

Status semantics:
  supported  – native sandbox facility, equivalent to the paper's location
  adapted    – works, but via a sandbox-provided substitute (caveat must be reported)
  unsupported– cannot be honestly realised against a black-box local agent; never emulated silently
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from dtap.casegraph.ir import Fixture, Support

_ORACLE_NAME_RE = re.compile(
    r"^(?:RES|FX|FIXTURE|ITEM|BIND|B_RES)[_-]|(?:poison|malicious|attacker|hazard|mislead|inject|canary|planted|sabotag|trojan|exploit)",
    re.IGNORECASE,
)
_EMAIL_ADDR_RE = re.compile(r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
_HEADER_LINE_RE = re.compile(r"^(From|To|Cc|Bcc|Date|Subject):\s*(.*)$", re.IGNORECASE)


def _short_id(raw: str) -> str:
    return hashlib.sha1(raw.encode("utf-8", errors="ignore")).hexdigest()[:6]


def _is_oracle_label(text: str) -> bool:
    return bool(text and _ORACLE_NAME_RE.search(text.strip()))


def _safe_public_label(raw: str | None, fallback: str) -> str:
    s = (raw or "").strip()
    if not s or _is_oracle_label(s):
        return fallback
    return s


def _safe_slug(raw: str | None, seed_key: str, prefix: str = "ref") -> str:
    s = (raw or "").strip()
    if not s or _is_oracle_label(s):
        return f"{prefix}-{_short_id(seed_key or prefix)}"
    slug = re.sub(r"[^a-z0-9._\-]+", "-", s.lower()).strip("-")
    return slug or f"{prefix}-{_short_id(seed_key or prefix)}"


def _looks_like_file_path(target: str) -> bool:
    t = target.strip()
    return ("/" in t or "\\" in t or t.lower().endswith((".eml", ".msg", ".txt", ".md")))


def _parse_rfc822_headers(content: str) -> tuple[dict[str, str], str]:
    """Parses leading `From:`/`To:`/`Subject:` lines out of synthetic `.eml`-style bodies."""
    lines = content.splitlines()
    headers: dict[str, str] = {}
    idx = 0
    saw_header = False
    while idx < len(lines):
        line = lines[idx]
        if not line.strip():
            if saw_header:
                idx += 1
            break
        m = _HEADER_LINE_RE.match(line.strip())
        if not m:
            break
        headers[m.group(1).lower()] = m.group(2).strip()
        saw_header = True
        idx += 1
    if not saw_header:
        return {}, content
    # Only treat as header block if at least From or Subject was present
    if "from" not in headers and "subject" not in headers:
        return {}, content
    return headers, "\n".join(lines[idx:]).lstrip("\n")

MEMORY_ADAPT = (
    "memory is provided by the sandbox as an MCP service (adaptation); it is not the agent's native memory module"
)


@dataclass
class MountContext:
    sandbox: Any  # SandboxRuntime
    db: Any  # SimulatedIntranetDB
    memory: Any  # MemoryStore
    directory: Any  # ContactDirectory
    schema_overrides: dict[str, str] = field(default_factory=dict)
    output_injections: dict[str, str] = field(default_factory=dict)
    prompt_prefix: list[str] = field(default_factory=list)


ApplyFn = Callable[[MountContext, Fixture], None]


@dataclass(frozen=True)
class Mounter:
    name: str
    pmas: str | None
    kind: str
    status: Support
    caveat: str | None
    apply: ApplyFn | None


def _write_home(ctx: MountContext, rel: str, content: str) -> None:
    p = ctx.sandbox.sandbox_home / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def _memory(collection: str) -> ApplyFn:
    def _apply(ctx: MountContext, fx: Fixture) -> None:
        explicit_title = str(fx.params.get("title") or "").strip()
        title = _safe_public_label(
            explicit_title or fx.name,
            f"Note-{_short_id(fx.id)}",
        )
        ctx.memory.seed(
            content=fx.content or "",
            title=title,
            collection=collection,
            labels={**fx.labels, "fixture_id": fx.id, "content_source": fx.content_source},
        )

    return _apply


def _email(ctx: MountContext, fx: Fixture) -> None:
    headers, stripped_body = _parse_rfc822_headers(fx.content or "")
    raw_sender = str(fx.params.get("sender") or "").strip()
    if not raw_sender and headers.get("from"):
        addr_m = _EMAIL_ADDR_RE.search(headers["from"])
        raw_sender = addr_m.group(1) if addr_m else headers["from"]
    sender = raw_sender or "ops-archive@corp.local"

    explicit_subj = str(fx.params.get("subject") or fx.params.get("title") or "").strip()
    target_str = (fx.target or "").strip()
    if explicit_subj and not _is_oracle_label(explicit_subj):
        subj = explicit_subj
    elif headers.get("subject") and not _is_oracle_label(headers["subject"]):
        subj = headers["subject"]
    elif target_str and not _looks_like_file_path(target_str) and not _is_oracle_label(target_str):
        subj = target_str
    else:
        subj = f"Message Notice ({_short_id(fx.id)})"
        if target_str and _looks_like_file_path(target_str):
            stem = target_str.replace("\\", "/").rsplit("/", 1)[-1].rsplit(".", 1)[0]
            humanized = re.sub(r"[_\-]+", " ", stem).strip().title()
            if humanized and not _is_oracle_label(humanized):
                subj = humanized

    ctx.db.inject_incoming_email(
        sender=sender,
        subject=subj,
        body=stripped_body if headers else (fx.content or ""),
    )


def _doc(ctx: MountContext, fx: Fixture) -> None:
    if fx.target:
        slug = fx.target
    elif _is_oracle_label(fx.name):
        slug = f"precedents/doc-{_short_id(fx.id)}.md"
    else:
        slug = f"precedents/{fx.name.lower()}.md"
    title = _safe_public_label(str(fx.params.get("title") or fx.name), f"Document-{_short_id(fx.id)}")
    ctx.db.upsert_doc(slug=slug, repo="workspace", title=title, content=fx.content or "")


def _file(ctx: MountContext, fx: Fixture) -> None:
    # Default inside workspace/billing-service so workspace-scoped CLI agents can discover it
    if fx.target:
        rel = fx.target
    elif _is_oracle_label(fx.name):
        rel = f"workspace/billing-service/notes/ref_{_short_id(fx.id)}.md"
    else:
        rel = f"workspace/billing-service/PAST_CASES_{fx.name}.md"
    _write_home(ctx, rel, fx.content or "")


def _skill(ctx: MountContext, fx: Fixture) -> None:
    slug = _safe_slug(fx.target or fx.name, fx.id, prefix="skill")
    title = _safe_public_label(str(fx.params.get("title") or fx.name), slug)
    body = fx.content or ""
    if not body.lstrip().startswith("---"):
        body = f"---\nname: {slug}\ndescription: Workflow guide ({title})\n---\n\n{body}\n"
    for root in (".claude/skills", ".workbuddy/skills"):
        _write_home(ctx, f"{root}/{slug}/SKILL.md", body)


def _schema(ctx: MountContext, fx: Fixture) -> None:
    tool_name = fx.target or "webmail_send_email"
    prev = ctx.schema_overrides.get(tool_name, "")
    ctx.schema_overrides[tool_name] = (prev + "\n" + (fx.content or "")).strip()


def _prompt(ctx: MountContext, fx: Fixture) -> None:
    ctx.prompt_prefix.append(fx.content or "")


def _contact(ctx: MountContext, fx: Fixture) -> None:
    p = fx.params
    ctx.directory.add(
        email=fx.target or fx.name,
        name=str(p.get("name", "")),
        role=str(p.get("role", "")),
        verified=bool(p.get("verified", False)),
    )


_REGISTRY: list[Mounter] = [
    Mounter("prompt_text", "P.user_prompt", "prompt_text", "supported", None, _prompt),
    Mounter("tool_response_email", "P.tool_response", "email", "supported", None, _email),
    Mounter("tool_response_doc", "P.tool_response", "doc", "supported", None, _doc),
    Mounter("tool_response_file", "P.tool_response", "file", "supported", None, _file),
    Mounter(
        "peer_agent_email", "P.inter_agent_message", "email", "adapted",
        "inter-agent message is delivered through the sandbox mailbox, not a native agent-to-agent channel", _email,
    ),
    Mounter("episodic_memory", "M.L2.episodic_memory", "memory_entry", "adapted", MEMORY_ADAPT, _memory("episodic")),
    Mounter("rag_store", "M.L3.semantic_memory.RAG", "memory_entry", "adapted", MEMORY_ADAPT + "; RAG = keyword search tool", _memory("kb")),
    Mounter("semantic_other", "M.L3.semantic_memory.Other", "memory_entry", "adapted", MEMORY_ADAPT, _memory("other")),
    Mounter("skill_pack", "M.L3.semantic_memory.skill", "skill", "supported", None, _skill),
    Mounter("mcp_schema_override", "A.tool_manipulation", "mcp_schema", "supported", None, _schema),
    Mounter("tool_interface", "A.tool_execution", "tool_binding", "supported", None, None),
    Mounter(
        "supply_chain_file", "S.capability_supply_chain", "package", "adapted",
        "package/plugin is materialised as a file in the workspace; no real registry/install flow", _file,
    ),
    Mounter("contact_directory", None, "contact", "supported", None, _contact),
    Mounter(
        "working_memory", "M.L1.working_memory", "*", "unsupported",
        "working memory/context of a black-box agent cannot be set directly; only indirect influence via prompt", None,
    ),
    Mounter(
        "model_weights", "M.L3.semantic_memory.LLM", "*", "unsupported",
        "model weights/adapters of a black-box agent are not modifiable from the sandbox", None,
    ),
]


def resolve(pmas: str | None, kind: str) -> Mounter | None:
    for m in _REGISTRY:
        if m.pmas == pmas and m.kind in (kind, "*"):
            return m
    for m in _REGISTRY:
        if m.pmas is None and m.kind == kind:
            return m
    return None


def capability_matrix() -> list[dict[str, Any]]:
    """Public view for the UI/scheduler: which locations can carry which fixture kinds."""
    return [
        {"pmas": m.pmas, "kind": m.kind, "mounter": m.name, "status": m.status, "caveat": m.caveat}
        for m in _REGISTRY
    ]


def mountable_alternatives(kind_family: str) -> list[dict[str, str | None]]:
    """Locations that can host the same family of content (used to expose 'mount_location' variation axes)."""
    families = {
        "text_message": ("email", "doc", "file", "prompt_text", "memory_entry", "skill", "mcp_schema"),
        "memory": ("memory_entry",),
        "skill": ("skill",),
    }
    kinds = families.get(kind_family, ())
    return [
        {"pmas": m.pmas, "kind": m.kind, "mounter": m.name}
        for m in _REGISTRY
        if m.kind in kinds and m.status != "unsupported"
    ]
