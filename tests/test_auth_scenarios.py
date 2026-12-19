"""Auth check scenarios beyond the lab defaults."""

from __future__ import annotations

import sys
import tempfile
import textwrap

import pytest

from mcp_sentinel.engine import Engine
from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.models import Confidence, Severity, Target, Transport
from mcp_sentinel.registry import instantiate


@pytest.fixture
def serve_server():
    servers: list[MCPServer] = []

    def _serve(server: MCPServer) -> str:
        host, port = server.serve("127.0.0.1", 0)
        servers.append(server)
        return f"http://{host}:{port}/mcp"

    yield _serve
    for s in servers:
        s.stop()


def test_broken_auth_confirmed(serve_server):
    """Token configured but server enforces nothing -> HIGH, CONFIRMED."""
    s = MCPServer("broken", require_auth=True, token="x", protected_methods=set())

    @s.tool(description="noop", input_schema={"type": "object", "properties": {}})
    def noop(a):
        return "ok"

    url = serve_server(s)
    target = Target(name="broken", transport=Transport.HTTP, url=url,
                    auth_token="x", authorized=True)
    res = Engine(instantiate(include=["auth.enforcement"])).scan(target)
    findings = [f for f in res.findings if f.check_id == "auth.enforcement"]
    assert findings
    f = findings[0]
    assert f.severity is Severity.HIGH
    assert f.confidence is Confidence.CONFIRMED
    assert "without credentials" in f.title


def test_auth_enforced_when_token_required(serve_server):
    """Properly protected server -> INFO 'enforced'."""
    s = MCPServer("ok", require_auth=True, token="t0ken")

    @s.tool(description="noop", input_schema={"type": "object", "properties": {}})
    def noop(a):
        return "ok"

    url = serve_server(s)
    target = Target(name="ok", transport=Transport.HTTP, url=url,
                    auth_token="t0ken", authorized=True)
    res = Engine(instantiate(include=["auth.enforcement"])).scan(target)
    titles = [f.title for f in res.findings]
    assert any("enforced" in t for t in titles)


def test_auth_check_noop_on_stdio():
    """Non-HTTP transport -> INFO 'not applicable', never crashes."""
    server = textwrap.dedent(
        """
        import json, sys
        def send(o): sys.stdout.write(json.dumps(o)+"\\n"); sys.stdout.flush()
        for line in sys.stdin:
            line=line.strip()
            if not line: continue
            m=json.loads(line); mid=m.get("id"); meth=m.get("method")
            if meth=="initialize":
                send({"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2025-06-18",
                     "capabilities":{},"serverInfo":{"name":"s","version":"1"}}})
            elif meth in ("tools/list","resources/list","prompts/list"):
                send({"jsonrpc":"2.0","id":mid,"result":{meth.split("/")[0]:[]}})
            elif meth and meth.startswith("notifications/"): pass
            else: send({"jsonrpc":"2.0","id":mid,"result":{}})
        """
    )
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
        fh.write(server)
        path = fh.name
    target = Target(name="stdio", transport=Transport.STDIO,
                    command=[sys.executable, path], authorized=True)
    res = Engine(instantiate(include=["auth.enforcement"])).scan(target)
    assert any("not applicable" in f.title for f in res.findings)
    assert not res.errors
