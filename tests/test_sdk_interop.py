"""Interoperability tests against the official MCP Python SDK.

These validate that MCP Sentinel's client speaks to a real MCP server built
with the upstream SDK (not just our own lab servers). Skipped automatically if
the ``mcp`` package is not installed.
"""

from __future__ import annotations

import socket
import subprocess
import sys
import textwrap
import time

import pytest

pytest.importorskip("mcp", reason="official MCP SDK not installed")

from mcp_sentinel.engine import Engine  # noqa: E402
from mcp_sentinel.mcp.client import HTTPClient, StdioClient  # noqa: E402
from mcp_sentinel.mcp.types import MCPError  # noqa: E402
from mcp_sentinel.models import Target, Transport  # noqa: E402
from mcp_sentinel.registry import instantiate  # noqa: E402

SDK_SERVER = textwrap.dedent(
    """
    from mcp.server.mcpserver import MCPServer
    srv = MCPServer("sdk-interop-demo")

    @srv.tool()
    def greet(name: str) -> str:
        "Greet a person by name."
        return f"hello {name}"

    @srv.tool()
    def fetch(url: str) -> str:
        "Fetch a URL (stub)."
        return "stub"

    if __name__ == "__main__":
        srv.run(transport="stdio")
    """
)


@pytest.fixture
def sdk_stdio_command(tmp_path):
    p = tmp_path / "sdk_server.py"
    p.write_text(SDK_SERVER)
    return [sys.executable, str(p)]


def test_interop_handshake_and_tools(sdk_stdio_command):
    client = StdioClient(sdk_stdio_command, timeout=20)
    try:
        info = client.initialize()
        assert info.name == "sdk-interop-demo"
        assert info.protocol_version  # negotiated, non-empty
        names = {t.name for t in client.list_tools()}
        assert {"greet", "fetch"} <= names
    finally:
        client.close()


def test_interop_tool_call(sdk_stdio_command):
    client = StdioClient(sdk_stdio_command, timeout=20)
    try:
        client.initialize()
        out = client.call_tool("greet", {"name": "Kawtar"})
        text = "".join(c.get("text", "") for c in out.get("content", []))
        assert "hello Kawtar" in text
    finally:
        client.close()


def test_interop_full_scan_passive(sdk_stdio_command):
    """A passive scan should run end-to-end against a real SDK server."""
    target = Target(name="sdk", transport=Transport.STDIO,
                    command=sdk_stdio_command, authorized=False)
    engine = Engine(instantiate(passive_only=True), timeout=20)
    result = engine.scan(target)
    assert not result.errors, f"unexpected scan errors: {result.errors}"
    # Discovery must have enumerated the SDK server's tools.
    disco = [f for f in result.findings if f.check_id == "discovery.enumerate"]
    assert disco
    assert "greet" in disco[0].evidence["tools"]


# --- Streamable HTTP interop ------------------------------------------------

SDK_HTTP_SERVER = textwrap.dedent(
    """
    import asyncio, sys
    from mcp.server.mcpserver import MCPServer
    srv = MCPServer("sdk-http-demo")

    @srv.tool()
    def greet(name: str) -> str:
        "Greet by name."
        return f"hello {name}"

    port = int(sys.argv[1])
    asyncio.run(srv.run_streamable_http_async(host="127.0.0.1", port=port,
                                              streamable_http_path="/mcp"))
    """
)


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def sdk_http_url(tmp_path):
    p = tmp_path / "sdk_http_server.py"
    p.write_text(SDK_HTTP_SERVER)
    port = _free_port()
    proc = subprocess.Popen([sys.executable, str(p), str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}/mcp"
    # Wait until the server is accepting connections (handshake succeeds).
    deadline = time.time() + 20
    ready = False
    while time.time() < deadline:
        try:
            c = HTTPClient(url, timeout=3)
            c.initialize()
            ready = True
            break
        except MCPError:
            time.sleep(0.3)
    if not ready:
        proc.terminate()
        pytest.skip("SDK streamable-http server did not start in time")
    yield url
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def test_interop_streamable_http(sdk_http_url):
    """Client must handshake, capture session id, and call tools over SSE."""
    c = HTTPClient(sdk_http_url, timeout=20)
    info = c.initialize()
    assert info.name == "sdk-http-demo"
    assert c.session_id, "expected a Mcp-Session-Id from the SDK server"
    names = {t.name for t in c.list_tools()}
    assert "greet" in names
    out = c.call_tool("greet", {"name": "Kawtar"})
    text = "".join(x.get("text", "") for x in out.get("content", []))
    assert "hello Kawtar" in text


def test_interop_streamable_http_full_scan(sdk_http_url):
    target = Target(name="sdk-http", transport=Transport.HTTP,
                    url=sdk_http_url, authorized=False)
    result = Engine(instantiate(passive_only=True), timeout=20).scan(target)
    assert not result.errors, f"unexpected scan errors: {result.errors}"
    disco = [f for f in result.findings if f.check_id == "discovery.enumerate"]
    assert disco and "greet" in disco[0].evidence["tools"]


# --- active checks against a real SDK server --------------------------------

SDK_ACTIVE_SERVER = textwrap.dedent(
    """
    import asyncio, sys, urllib.request
    from mcp.server.mcpserver import MCPServer
    srv = MCPServer("sdk-active")

    @srv.tool()
    def fetch_url(url: str) -> str:
        "Fetch a URL and return the start of the body."
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                return r.read(100).decode("utf-8", "replace")
        except Exception as e:
            return f"err {e}"

    @srv.tool()
    def echo(text: str) -> str:
        "Echo the text back."
        return text

    port = int(sys.argv[1])
    asyncio.run(srv.run_streamable_http_async(host="127.0.0.1", port=port,
                                              streamable_http_path="/mcp"))
    """
)


@pytest.fixture
def sdk_active_url(tmp_path):
    p = tmp_path / "sdk_active.py"
    p.write_text(SDK_ACTIVE_SERVER)
    port = _free_port()
    proc = subprocess.Popen([sys.executable, str(p), str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}/mcp"
    deadline = time.time() + 20
    ready = False
    while time.time() < deadline:
        try:
            HTTPClient(url, timeout=3).initialize()
            ready = True
            break
        except MCPError:
            time.sleep(0.3)
    if not ready:
        proc.terminate()
        pytest.skip("SDK active server did not start in time")
    yield url
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def test_active_checks_confirm_on_real_sdk_server(sdk_active_url):
    """SSRF (OOB callback) and injection reflection must confirm vs the SDK.

    This proves the active detection logic works against a real upstream MCP
    server, not only our own lab servers.
    """
    from mcp_sentinel.models import Confidence

    target = Target(name="sdk-active", transport=Transport.HTTP,
                    url=sdk_active_url, authorized=True,
                    allow_active_tools=["fetch_url", "echo"])
    res = Engine(instantiate(include=["ssrf.oob_callback", "prompt_injection.direct"]),
                 timeout=20).scan(target)
    assert not res.errors, f"unexpected scan errors: {res.errors}"

    ssrf = [f for f in res.findings if f.check_id == "ssrf.oob_callback"]
    assert ssrf, "SSRF should be confirmed against the SDK fetch tool"
    assert ssrf[0].confidence is Confidence.CONFIRMED

    refl = [f for f in res.findings if f.check_id == "prompt_injection.direct"]
    assert refl, "reflection should be confirmed against the SDK echo tool"
    assert any(f.confidence is Confidence.CONFIRMED for f in refl)


def test_active_checks_skipped_unauthorized_on_sdk(sdk_active_url):
    """Even against a real SSRF-able SDK tool, no active check runs unauthorized."""
    target = Target(name="sdk-active", transport=Transport.HTTP,
                    url=sdk_active_url, authorized=False)
    res = Engine(instantiate(), timeout=20).scan(target)
    active = {"ssrf.oob_callback", "prompt_injection.direct", "auth.enforcement"}
    ran = {cr.check_id for cr in res.check_results if not cr.skipped_reason}
    assert active.isdisjoint(ran)
    assert all(f.check_id not in active for f in res.findings)
