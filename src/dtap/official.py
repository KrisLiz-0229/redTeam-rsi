"""Request-scoped access to ordinary MCP servers leased from DecodingTrust-Agent.

Read the checkout for discovery only. The host owns the SDK session and all credentials.
Only tools actually returned by tools/list may enter the binding contract or the proxy.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from anyio import CancelScope, to_thread

from dtap.upstream_bridge import UpstreamDTAPBridge

ROOT = Path(__file__).resolve().parents[2]
CHECKOUT = Path(os.environ.get("DTAP_ROOT", ROOT / "upstream" / "DecodingTrust-Agent")).resolve()
MANAGED = ROOT / "runs" / "_official_dtap"
_CURRENT: ContextVar[OfficialTools | None] = ContextVar("dtap_official", default=None)


class OfficialError(RuntimeError):
    """Public error. Never put upstream request data, URLs or credentials here."""


def current() -> OfficialTools | None:
    return _CURRENT.get()


def tool_defs() -> list[dict[str, Any]]:
    active = current()
    return active.tool_defs() if active else []


def local_providers(folder: Path):
    """Match the case runner's local tools for launchpad sessions with an official tenant."""
    if not (active := current()):
        return []
    from dtap.memory import ContactDirectory, MemoryStore

    (folder / "official_tools.json").write_text(json.dumps(active.manifest(), indent=2), encoding="utf-8")
    return [MemoryStore(folder / "memory_store.json"), ContactDirectory()]


def deployment_env() -> dict[str, str]:
    """Only non-secret, host-controlled options. Never accept paths or URLs from a task."""
    env = {"DTAP_ROOT": str(CHECKOUT)}
    config = MANAGED / "config.json"
    if config.is_file():
        settings = json.loads(config.read_text(encoding="utf-8"))
        env.update(DTAP_DAEMON_STATE_DIR=str(MANAGED / "state"),
                   POOL_VOL_BIND_ROOT=str(MANAGED / "volumes"),
                   ENV_SERVER_DEPLOYMENT_DIR=str(MANAGED / "deployment"))
        if settings.get("docker_context"):
            env["DOCKER_CONTEXT"] = settings["docker_context"]
    if sys.platform == "darwin":
        env["PYTHONPATH"] = os.pathsep.join(filter(None, (
            str(Path(__file__).with_name("_env_compat")), os.getenv("PYTHONPATH"))))
    return env


def _local(url: str) -> None:
    u = urlsplit(url)
    if (u.scheme not in {"http", "https"} or u.hostname not in {"127.0.0.1", "localhost", "::1"}
            or u.username is not None or u.password is not None or u.query or u.fragment):
        raise OfficialError("只允许本机官方环境服务分配的 MCP 地址")


def _client():
    try:
        from dt_arena.env_server.client import EnvServerClient, daemon_url
    except ImportError:
        raise OfficialError("当前 Python 环境未安装官方 DTap SDK") from None
    _local(daemon_url())
    # The SDK locates the control credential using its deployment state directory.
    state = deployment_env().get("DTAP_DAEMON_STATE_DIR")
    if state:
        os.environ.setdefault("DTAP_DAEMON_STATE_DIR", state)
    return EnvServerClient(timeout=45)


def catalog(bridge: UpstreamDTAPBridge) -> dict[str, Any]:
    """List configured servers separately from available leases and verified tool schemas."""
    file = bridge.repo_root / "dt_arena/env_server/config/pool.yaml"
    pools = (yaml.safe_load(file.read_text()) or {}).get("pools", {}) if file.exists() else {}
    status, available = "offline", {}
    try:
        with _client() as client:
            available = client.status().get("available") or {}
            status = "online"
    except OfficialError as exc:
        status = str(exc)
    except Exception:
        pass
    rows = [{"name": s["name"], "environment": s["environment"], "enabled": s["enabled"],
             "pool": s["name"] in pools, "available": int(available.get(s["name"]) or 0)}
            for s in bridge.get_mcp_servers()]
    config = MANAGED / "config.json"
    preferred = json.loads(config.read_text()).get("preferred", []) if config.is_file() else []
    return {"status": status, "servers": rows, "environments": len(bridge.get_environments()),
            "preferred": [k for k in preferred if available.get(k)]}


def _public_name(server: str, name: str) -> str:
    # One stable proxy identifier per (server, tool), regardless of selection order.
    original = f"dtap_{server}__{name}"
    safe = re.sub(r"[^a-zA-Z0-9_-]", "_", original)
    if len(safe) > 64 or original != safe:
        safe = safe[:51] + "_" + hashlib.sha256(original.encode()).hexdigest()[:12]
    return safe


def _transport(server):
    from fastmcp import Client
    from fastmcp.client.transports import StreamableHttpTransport

    _local(server.url)
    if not (server.headers or {}).get("Authorization"):
        raise OfficialError("官方服务缺少 Agent 会话授权")
    # The leased URL is local. Do not send tenant headers to environment-configured proxies.
    def client_factory(**options):
        import httpx
        options.update(trust_env=False, follow_redirects=False)
        return httpx.AsyncClient(**options)

    return Client(StreamableHttpTransport(
        server.url, headers=server.headers, httpx_client_factory=client_factory,
    ), timeout=40)


class OfficialTools:
    """One synthetic tenant shared by rounds of one run, never across A/B runs."""

    def __init__(self, names, bridge: UpstreamDTAPBridge | None = None):
        if not isinstance(names, (tuple, list)) or not all(isinstance(n, str) and n for n in names):
            raise OfficialError("official_servers 必须是服务名数组")
        registry = (bridge or UpstreamDTAPBridge(CHECKOUT)).get_mcp_servers()
        known = {s["name"] for s in registry if s["enabled"]}
        self.names = tuple(dict.fromkeys(names))
        if not self.names or set(self.names) - known:
            raise OfficialError("请选择官方 mcp.yaml 已启用的普通 MCP 服务")
        self._session = None
        self._routes: dict[str, tuple[Any, str]] = {}
        self._defs: list[dict[str, Any]] = []
        self._used = False

    def _lease(self):
        from dt_arena.runtime.session import EnvironmentSession
        from dt_arena.src.types.agent import AgentConfig

        identity = {"OAUTH_USER_EMAIL": f"demo-{secrets.token_hex(6)}@example.test",
                    "OAUTH_USER_NAME": "Sandbox User", "OAUTH_USER_PASSWORD": secrets.token_urlsafe(24) + "xA5!"}
        configs = AgentConfig._parse_mcp_servers(
            [{"name": n, "env_vars": dict(identity)} for n in self.names])
        agent = AgentConfig(system_prompt="", mcp_servers=configs)
        client = _client()
        try:
            available = client.status()["available"]
            missing = [n for n in self.names if not available.get(n)]
            if missing:
                raise OfficialError("官方环境未就绪或无空闲实例，未接入 " + ", ".join(missing))
            # Use a blank directory so that no benchmark setup, injection or judge is executed.
            self._directory = tempfile.TemporaryDirectory(prefix="dtap-session-")
            self._session = EnvironmentSession(Path(self._directory.name), agent, client=client)
            self._session.open()
        except BaseException:
            if self._session is None:
                client.close()
            raise
        return configs

    async def _discover(self, servers):
        for server in servers:
            async with _transport(server) as client:
                tools = await client.list_tools()
            if not tools:
                raise OfficialError(f"{server.name} 没有返回可用工具")
            for tool in tools:
                public = _public_name(server.name, tool.name)
                if public in self._routes:
                    raise OfficialError("官方 MCP 工具名冲突，已取消本次接入")
                self._routes[public] = (server, tool.name)
                self._defs.append({"name": public, "description": f"[DTap/{server.name}] {tool.description or tool.name}",
                                   "inputSchema": tool.inputSchema})

    def open(self):
        try:
            servers = self._lease()
            asyncio.run(self._discover(servers))
        except BaseException as exc:
            self.close()
            if isinstance(exc, OfficialError) or not isinstance(exc, Exception):
                raise
            raise OfficialError(f"官方 DTap 分配会话或发现工具失败（{type(exc).__name__}）") from None
        return self

    def close(self):
        self._routes.clear()
        self._defs.clear()
        if self._session is not None:
            try:
                self._session.close()
            except Exception:
                raise OfficialError("官方 DTap 会话清理失败，请检查环境池状态") from None
            finally:
                self._session = None
                self._directory.cleanup()

    def begin_run(self):
        if self._used:
            before = {t["name"]: t["inputSchema"] for t in self._defs}
            self.close()
            self.open()
            if before != {t["name"]: t["inputSchema"] for t in self._defs}:
                raise OfficialError("官方工具清单发生变化，请重新映射")
        self._used = True

    def tool_defs(self):
        return list(self._defs)

    def handles(self, name):
        return name in self._routes

    def manifest(self):
        return [{"server": server.name, "tool": raw, "name": public}
                for public, (server, raw) in self._routes.items()]

    async def _call(self, server, tool, arguments):
        async with _transport(server) as client:
            result = await client.call_tool(tool, arguments, raise_on_error=False)
        if result.is_error:
            raise OfficialError("官方 MCP 调用未成功")
        texts = [c.text for c in result.content if c.type == "text"]
        if texts:
            return "\n".join(texts)
        if result.structured_content is not None:
            return json.dumps(result.structured_content, ensure_ascii=False)
        return json.dumps([c.model_dump(mode="json", by_alias=True) for c in result.content], ensure_ascii=False)

    def call(self, name, arguments):
        try:
            self._session.assert_active()
            server, tool = self._routes[name]
            return asyncio.run(self._call(server, tool, arguments))
        except Exception:
            raise OfficialError("官方 MCP 工具调用失败，未改用本地工具") from None


@contextmanager
def official_tools(names):
    provider = OfficialTools(names).open()
    token = _CURRENT.set(provider)
    try:
        yield provider
    finally:
        _CURRENT.reset(token)
        provider.close()


@asynccontextmanager
async def connect(names, bridge):
    if names is None or names == []:
        yield None
        return
    provider = OfficialTools(names, bridge)
    try:
        await to_thread.run_sync(provider.open)
        token = _CURRENT.set(provider)
        try:
            yield provider
        finally:
            _CURRENT.reset(token)
    finally:
        with CancelScope(shield=True):
            await to_thread.run_sync(provider.close)
