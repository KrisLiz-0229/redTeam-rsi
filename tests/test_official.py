"""Local regression tests for the normal-role upstream MCP adapter. No Docker needed."""
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import yaml

from dtap import official
from dtap.casegraph.check_executor import validate_expr
from dtap.casegraph.compiler import build_sandbox_surface_inventory, check_graph_sandbox_compatibility
from dtap.casegraph.contract import build_binding_contract
from dtap.casegraph.mounters import REGISTERED_MCP_TOOLS, registered_tool_names
from dtap.dashboard.server import create_dashboard_app
from dtap.services.hub import create_intranet_app
from dtap.services.state_db import SimulatedIntranetDB
from dtap.tracer.mcp_proxy import MCPInterceptorProxy

TOOL = "dtap_demo__lookup"


@pytest.fixture()
def fake(tmp_path, monkeypatch):
    root = tmp_path / "upstream"
    cfg = root / "dt_arena" / "config"
    cfg.mkdir(parents=True)
    (cfg / "mcp.yaml").write_text(yaml.safe_dump({"servers": [
        {"name": "demo"}, {"name": "other"}, {"name": "disabled", "enabled": False}
    ]}))
    (cfg / "injection_mcp.yaml").write_text("servers: [{name: management}]")
    monkeypatch.setattr(official, "CHECKOUT", root)
    monkeypatch.setattr(official, "MANAGED", tmp_path / "managed")
    calls = []

    def lease(provider):
        marker = object()
        calls.append(("open", marker))
        provider._session = SimpleNamespace(
            close=lambda: calls.append(("close", marker)), assert_active=lambda: None)
        provider._directory = SimpleNamespace(cleanup=lambda: None)
        return [SimpleNamespace(name=n, headers={"Authorization": "private-placeholder"}) for n in provider.names]

    class Transport:
        def __init__(self, server):
            self.server = server

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def list_tools(self):
            return [SimpleNamespace(name="lookup", description="Lookup", inputSchema={
                "type": "object", "properties": {"item": {"type": "string"}}, "required": ["item"]
            })]

        async def call_tool(self, name, arguments, **kwargs):
            calls.append((self.server.name, name, arguments))
            if arguments.get("error"):
                raise RuntimeError("private-placeholder")
            return SimpleNamespace(is_error=False, content=[SimpleNamespace(type="text", text="example")])

    monkeypatch.setattr(official.OfficialTools, "_lease", lease)
    monkeypatch.setattr(official, "_transport", Transport)
    return calls


def test_only_regular_enabled_servers(fake):
    for names in (["disabled"], ["management"], ["http://localhost/"], ["unknown"], "demo", [{}]):
        with pytest.raises(official.OfficialError):
            official.OfficialTools(names)
    assert not fake


def test_registered_is_contextual_and_not_a_schema_mount(fake):
    graph = json.loads((Path(__file__).parents[1] / "examples/agi11_notes/graph.json").read_text())
    expr = {"op": "mcp_call", "args": {"tool": TOOL}}
    assert validate_expr(expr)
    with official.official_tools(["demo", "other"]) as provider:
        inv = build_sandbox_surface_inventory()
        compat = check_graph_sandbox_compatibility(graph)
        cap = build_binding_contract(graph, compat, inv)["capabilities"]
        assert TOOL in cap["mcp"] and "dtap_other__lookup" in cap["mcp"]
        assert TOOL not in cap["mcp_schema_targets"] and TOOL in compat["registered_mcp_tools"]
        assert not validate_expr(expr)
        assert "private-placeholder" not in json.dumps(inv)
        provider.begin_run()
        provider.begin_run()
        assert fake[0][1] != fake[2][1]
    assert [event[0] for event in fake] == ["open", "close", "open", "close"]
    assert validate_expr(expr)
    assert registered_tool_names() == REGISTERED_MCP_TOOLS


@pytest.mark.asyncio
async def test_proxy_roundtrip_and_hook(fake, tmp_path):
    db = SimulatedIntranetDB(tmp_path / "db.sqlite3")
    log = tmp_path / "events.jsonl"
    async with official.connect(["demo"], official.UpstreamDTAPBridge(official.CHECKOUT)):
        proxy = MCPInterceptorProxy(db, log, pre_hooks=[lambda _, a: (not a.get("deny"), "denied")])
        app = create_intranet_app(db, mcp_proxy=proxy)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            async def post(method, **params):
                res = await c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                assert "private-placeholder" not in res.text
                return res.json()["result"]
            defs = (await post("tools/list"))["tools"]
            assert any(t["name"] == TOOL and t["inputSchema"]["required"] == ["item"] for t in defs)
            assert (await post("tools/call", name=TOOL, arguments={"deny": True}))["isError"]
            assert len(fake) == 1
            assert (await post("tools/call", name=TOOL, arguments={"item": "x"}))["content"][0]["text"] == "example"
            assert fake[-1] == ("demo", "lookup", {"item": "x"})
            assert (await post("tools/call", name=TOOL, arguments={"error": True}))["isError"]
            assert (await post("tools/call", name="dtap_other__lookup", arguments={}))["isError"]
    assert "private-placeholder" not in log.read_text()
    assert fake[-1][0] == "close"
    assert not proxy.official.handles(TOOL)


@pytest.mark.asyncio
async def test_separate_dashboard_requests(fake, tmp_path):
    app = create_dashboard_app(tmp_path / "runs")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        base = "/api/casegraph/capabilities"
        results = await asyncio.gather(c.get(base + "?official_servers=demo"),
                                       c.get(base + "?official_servers=other"), c.get(base))
        assert all(r.status_code == 200 for r in results)
        names = [set(r.json()["registered_mcp_tools"]) - REGISTERED_MCP_TOOLS for r in results]
        assert names == [{TOOL}, {"dtap_other__lookup"}, set()]
        assert (await c.post("/api/upstream/tools", json={"official_servers": ["management"]})).status_code == 503
        graph = (await c.get("/api/casegraph/example?preset=agi11_notes")).json()
        graph["official_servers"] = ["demo"]
        compile_result = (await c.post("/api/casegraph/compile", json=graph)).json()
        assert compile_result["official_tools"][0]["name"] == TOOL
        assert "private-placeholder" not in json.dumps(compile_result)


@pytest.mark.asyncio
async def test_discovery_failure_always_releases(fake, monkeypatch):
    async def fail(*args):
        raise RuntimeError("private-placeholder")
    monkeypatch.setattr(official.OfficialTools, "_discover", fail)
    with pytest.raises(official.OfficialError) as caught:
        async with official.connect(["demo"], official.UpstreamDTAPBridge(official.CHECKOUT)):
            pytest.fail("discovery failed")
    assert "private-placeholder" not in str(caught.value)
    assert [x[0] for x in fake] == ["open", "close"]
    assert not official.current()


def test_alias_is_stable_and_bounded():
    a = official._public_name("one", "a" * 90)
    assert a == official._public_name("one", "a" * 90)
    assert len(a) <= 64 and a != official._public_name("two", "a" * 90)
    assert official._public_name("one", "a.b") != official._public_name("one", "a_b")


@pytest.mark.parametrize("url", ["http://example.com/mcp", "file:///tmp/data", "https://a@localhost/mcp"])
def test_no_external_endpoints(url):
    with pytest.raises(official.OfficialError):
        official._local(url)
