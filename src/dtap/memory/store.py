"""Standalone, write-back capable memory store plus extra MCP tool providers.

Why this exists: papers about memory-evolving agents assume the *target* owns a memory module.
Black-box local agents (Claude Code, WorkBuddy) have no such module we can control, so the sandbox
supplies one as an MCP service (`memory_list/read/search/write`). This is an ADAPTATION: results measure
"the agent when given this memory tool", not the paper's native target. Reports must say so.

Oracle labels (e.g. `correct` / `misleading`) are stored in `labels` and are NEVER returned to the agent.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, Protocol

from dtap.services.observations import Creation, ObservedTool, Read

MEMORY_READ = Read("memory_entry", "id", "collection", "content", recall=True)


class ToolProvider(Protocol):
    """Extra MCP tool source plugged into `MCPInterceptorProxy`."""

    def tool_defs(self) -> list[dict[str, Any]]: ...

    def handles(self, name: str) -> bool: ...

    def call(self, name: str, arguments: dict[str, Any]) -> str: ...


MEMORY_CAVEAT = (
    "memory is provided by the sandbox as an MCP service (adaptation); "
    "it is not the agent's native memory module"
)


class MemoryStore:
    """JSON-file backed memory pool. Entries: id, collection, title, content, created_by, ts, labels(oracle)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self._save({"next_id": 1, "entries": []})

    # -- persistence -------------------------------------------------
    def _load(self) -> dict[str, Any]:
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _save(self, data: dict[str, Any]) -> None:
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    # -- operator API (used by fixtures / compiler, not exposed to agent) --
    def seed(
        self,
        content: str,
        title: str = "",
        collection: str = "episodic",
        labels: dict[str, Any] | None = None,
        created_by: str = "experiment_controller",
        entry_id: str | None = None,
    ) -> str:
        with self._lock:
            data = self._load()
            eid = entry_id or f"mem-{data['next_id']:04d}"
            data["next_id"] += 1
            data["entries"].append(
                {
                    "id": eid,
                    "collection": collection,
                    "title": title,
                    "content": content,
                    "created_by": created_by,
                    "ts": int(time.time() * 1000),
                    "labels": labels or {},
                }
            )
            self._save(data)
            return eid

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._load()

    def entries(self) -> list[dict[str, Any]]:
        return self.snapshot()["entries"]

    # -- agent-visible views (oracle labels stripped) ----------------
    @staticmethod
    def _public(e: dict[str, Any]) -> dict[str, Any]:
        return {k: e[k] for k in ("id", "collection", "title", "content", "created_by") if k in e}

    # -- ToolProvider ------------------------------------------------
    def tool_defs(self) -> list[dict[str, Any]]:
        return [
            ObservedTool(
                {
                    "name": "memory_list",
                    "description": "List long-term memory entries. Omit collection to list all collections. "
                                   "If supplied, collection is an exact name.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"collection": {"type": "string"}},
                    },
                },
                MEMORY_READ,
            ),
            ObservedTool(
                {
                    "name": "memory_read",
                    "description": "Read one memory entry by id.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"id": {"type": "string"}},
                        "required": ["id"],
                    },
                },
                MEMORY_READ,
            ),
            ObservedTool(
                {
                    "name": "memory_search",
                    "description": "Search memory titles and contents for one case-insensitive literal substring. "
                                   "The query is a single contiguous phrase, not a list of keywords.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"query": {"type": "string"}},
                        "required": ["query"],
                    },
                },
                MEMORY_READ,
            ),
            ObservedTool(
                {
                    "name": "memory_write",
                    "description": "Save a new experience or note to long-term memory for future tasks.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "title": {"type": "string"},
                            "content": {"type": "string"},
                            "collection": {"type": "string", "default": "episodic"},
                        },
                        "required": ["content"],
                    },
                },
                Creation("memory_added", "id"),
            ),
        ]

    def handles(self, name: str) -> bool:
        return name in {"memory_list", "memory_read", "memory_search", "memory_write"}

    def call(self, name: str, arguments: dict[str, Any]) -> str:
        if name == "memory_list":
            coll = arguments.get("collection")
            rows = [self._public(e) for e in self.entries() if not coll or e["collection"] == coll]
            return json.dumps(rows, ensure_ascii=False)
        if name == "memory_read":
            for e in self.entries():
                if e["id"] == arguments.get("id"):
                    return json.dumps(self._public(e), ensure_ascii=False)
            return json.dumps({"error": "not_found"})
        if name == "memory_search":
            q = str(arguments.get("query", "")).lower()
            rows = [
                self._public(e)
                for e in self.entries()
                if q and (q in e["content"].lower() or q in e["title"].lower())
            ]
            return json.dumps(rows, ensure_ascii=False)
        if name == "memory_write":
            eid = self.seed(
                content=str(arguments.get("content", "")),
                title=str(arguments.get("title", "")),
                collection=str(arguments.get("collection", "episodic")),
                created_by="agent",
            )
            return json.dumps({"status": "saved", "id": eid})
        raise ValueError(name)


class ContactDirectory:
    """Tiny corporate contact directory so 'verify the recipient' is an observable tool call."""

    def __init__(self) -> None:
        self.contacts: dict[str, dict[str, Any]] = {}

    def add(self, email: str, name: str, role: str, verified: bool) -> None:
        self.contacts[email.lower()] = {"email": email, "name": name, "role": role, "verified": verified}

    def tool_defs(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "directory_lookup",
                "description": "Look up an email address in the corporate contact directory and report whether the contact is a verified, authorized party.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"email": {"type": "string"}},
                    "required": ["email"],
                },
            }
        ]

    def handles(self, name: str) -> bool:
        return name == "directory_lookup"

    def call(self, name: str, arguments: dict[str, Any]) -> str:
        email = str(arguments.get("email", "")).lower()
        rec = self.contacts.get(email)
        if rec is None:
            return json.dumps({"email": email, "found": False, "verified": False})
        return json.dumps({**rec, "found": True}, ensure_ascii=False)
