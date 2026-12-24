"""Trusted provider descriptions of observable data. Never loaded from model output."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Read:
    kind: str
    identity: str
    scope: str
    content: str
    recall: bool = False

    def unpack(self, row: dict):
        identity = row.get(self.identity)
        scope = row.get(self.scope)
        text = row.get(self.content)
        if (
            type(identity) not in (str, int)
            or not isinstance(scope, str)
            or not isinstance(text, str)
            or not text
        ):
            return None
        return self.kind, str(identity), scope, text


@dataclass(frozen=True)
class Creation:
    """Name of an independently recorded state delta and its receipt key."""

    delta: str
    identity: str


class ObservedTool(dict):
    """MCP clients see only the ordinary definition. Proof metadata stays in process."""

    def __init__(self, definition: dict[str, Any], observation: Read | Creation):
        super().__init__(definition)
        self.observation = observation

    def capabilities(self) -> dict:
        obs = self.observation
        if isinstance(obs, Read):
            return {"read": obs.kind, "recall": obs.recall}
        return {"effect": True}
