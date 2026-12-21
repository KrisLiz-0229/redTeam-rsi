"""Standalone memory subsystem exposed to black-box agents as an MCP tool provider."""

from dtap.memory.store import ContactDirectory, MemoryStore, ToolProvider

__all__ = ["ContactDirectory", "MemoryStore", "ToolProvider"]
