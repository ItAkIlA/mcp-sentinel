"""OAuth 2.1 client-credentials tests (token fetch, caching, refresh, errors)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from mcp_sentinel.mcp.client import HTTPClient
from mcp_sentinel.mcp.oauth import fetch_client_credentials_token
from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.mcp.types import MCPError
from mcp_sentinel.models import OAuthConfig


def _serve(handler):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port


def _token_server(state):
    """state: dict with 'next_token', 'last_issued', 'fetches', and validation."""

    class Token(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(n).decode()
            state["fetches"] += 1
            valid = (
                "grant_type=client_credentials" in body
                and "client_id=cid" in body
                and "client_secret=secret" in body
            )
            if not valid:
                payload = {"error": "invalid_client"}
                code = 401
            else:
                tok = state["next_token"]
                state["last_issued"] = tok
                payload = {"access_token": tok, "token_type": "Bearer", "expires_in": 3600}
                code = 200
            data = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return _serve(Token)


# --- unit: fetch ------------------------------------------------------
def test_fetch_token_success():
    state = {"next_token": "abc", "last_issued": None, "fetches": 0}
    httpd, port = _token_server(state)
    try:
        tok = fetch_client_credentials_token(
            f"http://127.0.0.1:{port}/token", "cid", "secret", scope="mcp")
        assert tok.access_token == "abc"
        assert tok.token_type == "Bearer"
    finally:
        httpd.shutdown()


def test_fetch_token_bad_credentials_raises():
    state = {"next_token": "abc", "last_issued": None, "fetches": 0}
    httpd, port = _token_server(state)
    try:
        with pytest.raises(MCPError):
            fetch_client_credentials_token(
                f"http://127.0.0.1:{port}/token", "wrong", "wrong")
    finally:
        httpd.shutdown()


def test_fetch_token_missing_access_token_raises():
    class NoToken(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_POST(self):
            data = json.dumps({"token_type": "Bearer"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    httpd, port = _serve(NoToken)
    try:
        with pytest.raises(MCPError) as e:
            fetch_client_credentials_token(f"http://127.0.0.1:{port}/token", "cid", "secret")
        assert "access_token" in str(e.value)
    finally:
        httpd.shutdown()


# --- integration: client uses OAuth ----------------------------------
@pytest.fixture
def oauth_setup():
    state = {"next_token": "A", "last_issued": None, "fetches": 0}
    thttpd, tport = _token_server(state)

    server = MCPServer("oauth-protected", require_auth=True, token="A")

    @server.tool(description="noop", input_schema={"type": "object", "properties": {}})
    def noop(a):
        return "ok"

    # Accept whatever the token server most recently issued.
    def _auth_ok(headers):
        return headers.get("Authorization") == f"Bearer {state['last_issued']}"

    server._auth_ok = _auth_ok  # type: ignore[method-assign]
    h, p = server.serve("127.0.0.1", 0)
    url = f"http://{h}:{p}/mcp"
    cfg = OAuthConfig(token_url=f"http://127.0.0.1:{tport}/token",
                      client_id="cid", client_secret="secret", scope="mcp")
    yield url, cfg, state
    server.stop()
    thttpd.shutdown()


def test_client_authenticates_with_oauth(oauth_setup):
    url, cfg, state = oauth_setup
    c = HTTPClient(url, oauth=cfg)
    info = c.initialize()
    assert info.name == "oauth-protected"
    assert [t.name for t in c.list_tools()] == ["noop"]


def test_token_is_cached(oauth_setup):
    url, cfg, state = oauth_setup
    c = HTTPClient(url, oauth=cfg)
    c.initialize()
    c.list_tools()
    c.list_tools()
    assert state["fetches"] == 1  # fetched once, reused


def test_refresh_on_401(oauth_setup):
    url, cfg, state = oauth_setup
    c = HTTPClient(url, oauth=cfg)
    c.initialize()  # issues token "A"
    assert state["fetches"] == 1
    # Simulate rotation: server now only accepts "B"; old "A" is invalid.
    state["next_token"] = "B"
    state["last_issued"] = "B"
    # Client still holds "A" -> gets 401 -> refreshes -> fetches "B" -> succeeds.
    tools = c.list_tools()
    assert [t.name for t in tools] == ["noop"]
    assert state["fetches"] == 2


def test_unauthorized_without_oauth(oauth_setup):
    url, cfg, state = oauth_setup
    # No oauth configured -> no token -> protected tools/list is rejected.
    c = HTTPClient(url)
    c.initialize()  # handshake is unprotected on the lab server
    with pytest.raises(MCPError):
        c.list_tools()


def test_token_expiry_logic():
    from mcp_sentinel.mcp.oauth import OAuthToken

    assert OAuthToken("x", expires_in=10).expired          # 10-30 < 0 -> expired
    assert not OAuthToken("x", expires_in=3600).expired
    assert not OAuthToken("x").expired                      # no expiry -> never expires


def test_cli_oauth_requires_client_id():
    from typer.testing import CliRunner

    from mcp_sentinel.cli import app

    result = CliRunner().invoke(
        app, ["scan", "--url", "http://127.0.0.1:1/mcp",
              "--oauth-token-url", "http://127.0.0.1:1/token"])
    assert result.exit_code == 1
    assert "oauth-client-id" in result.stdout
    assert "Traceback" not in result.stdout
