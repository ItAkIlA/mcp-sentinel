"""The client records every JSON-RPC exchange exactly as it happened."""

from __future__ import annotations

import contextlib
import json
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from pydantic import ValidationError

from mcp_sentinel.mcp.client import HTTPClient, StdioClient
from mcp_sentinel.mcp.exchange import HIDDEN_HEADER, MAX_BODY_CHARS, ExchangeRecorder
from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.mcp.types import MCPError
from mcp_sentinel.models import OAuthConfig, Transport


@pytest.fixture
def raw_server():
    """Serve scripted ``(status, content_type, body)`` replies, one per request."""
    servers = []

    def _serve(*replies):
        queue = list(replies)

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                status, ctype, body = queue.pop(0)
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body.encode())))
                self.end_headers()
                self.wfile.write(body.encode())

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}/mcp"

    yield _serve
    for s in servers:
        s.shutdown()
        s.server_close()


def _echo_server(**kwargs) -> MCPServer:
    server = MCPServer("echo-srv", **kwargs)
    server.add_tool("echo", lambda a: a.get("text", ""), "Echo.",
                    {"type": "object", "properties": {"text": {"type": "string"}}})
    return server


# --- HTTP ---------------------------------------------------------------
def test_http_exchange_records_request_and_raw_response(serve_raw):
    client = HTTPClient(serve_raw(_echo_server()))
    before = datetime.now(UTC)
    result = client.call_tool("echo", {"text": "héllo"})

    ex = client.recorder.last
    assert ex is not None
    assert ex.transport is Transport.HTTP
    assert ex.method == "tools/call"
    assert ex.params == {"name": "echo", "arguments": {"text": "héllo"}}
    assert ex.request == {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ex.params}
    assert ex.http_status == 200
    assert ex.error is None
    assert before <= ex.started_at <= datetime.now(UTC)
    assert ex.duration_ms >= 0
    # The raw body really is what the caller's result was parsed from.
    assert json.loads(ex.response_body or "")["result"] == result


def test_exchanges_are_ordered_with_unique_ids(serve_raw):
    client = HTTPClient(serve_raw(_echo_server()))
    client.initialize()
    client.list_tools()
    exchanges = client.recorder.exchanges
    assert [e.method for e in exchanges] == [
        "initialize", "notifications/initialized", "tools/list"]
    assert len({e.id for e in exchanges}) == 3


def test_recorder_can_be_shared_between_clients(serve_raw):
    """The Origin check uses a second client; ids must not collide."""
    url, recorder = serve_raw(_echo_server()), ExchangeRecorder()
    HTTPClient(url, recorder=recorder).list_tools()
    HTTPClient(url, recorder=recorder).list_tools()
    assert [e.id for e in recorder.exchanges] == ["ex-1", "ex-2"]


def test_recorded_request_is_a_snapshot(serve_raw):
    client = HTTPClient(serve_raw(_echo_server()))
    arguments = {"text": "original"}
    client.call_tool("echo", arguments)
    arguments["text"] = "changed later"
    assert client.recorder.last.params["arguments"] == {"text": "original"}


def test_exchange_is_immutable(serve_raw):
    client = HTTPClient(serve_raw(_echo_server()))
    client.list_tools()
    with pytest.raises(ValidationError):
        client.recorder.last.response_body = "tampered"


def test_http_error_status_and_body_are_recorded(raw_server):
    client = HTTPClient(raw_server((403, "text/plain", "forbidden origin")))
    with pytest.raises(MCPError) as e:
        client.call("tools/list")
    assert e.value.code == 403 and e.value.data == "forbidden origin"  # behaviour unchanged
    ex = client.recorder.last
    assert (ex.http_status, ex.response_body, ex.error) == (403, "forbidden origin", None)


def test_unparseable_response_is_still_recorded(raw_server):
    client = HTTPClient(raw_server((200, "application/json", "<html>nope")))
    with pytest.raises(MCPError, match="invalid JSON"):
        client.call("tools/list")
    assert client.recorder.last.response_body == "<html>nope"


def test_sse_response_keeps_its_raw_framing(raw_server):
    body = 'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"tools":[]}}\n\n'
    client = HTTPClient(raw_server((200, "text/event-stream", body)))
    assert client.list_tools() == []
    assert client.recorder.last.response_body == body


def test_connection_failure_is_recorded_without_a_response():
    client = HTTPClient("http://127.0.0.1:1/mcp", timeout=2)
    with pytest.raises(MCPError):
        client.call("tools/list")
    ex = client.recorder.last
    assert ex.response_body is None and ex.http_status is None
    assert "connection failed" in ex.error


def test_oversized_body_is_cut_in_the_record_only(raw_server):
    text = "A" * (MAX_BODY_CHARS + 500)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"text": text}})
    client = HTTPClient(raw_server((200, "application/json", body)))
    assert client.call("x")["text"] == text  # the caller still gets everything
    ex = client.recorder.last
    assert ex.response_truncated
    assert ex.response_body == body[:MAX_BODY_CHARS]


# --- headers and credentials --------------------------------------------
def test_auth_probe_is_distinguishable_from_an_authenticated_request(serve_raw):
    client = HTTPClient(serve_raw(_echo_server()), auth_token="operator-secret")
    client.call("tools/list")
    client.call("tools/list", auth_token=None)
    with_token, without = client.recorder.exchanges
    assert with_token.request_headers["Authorization"] == HIDDEN_HEADER
    assert "Authorization" not in without.request_headers


def test_only_protocol_header_values_are_recorded(serve_raw):
    client = HTTPClient(serve_raw(_echo_server()), auth_token="operator-secret",
                        headers={"X-Custom": "custom-secret", "Origin": "https://evil.test"})
    client.session_id = "session-secret"
    client.list_tools()
    ex = client.recorder.last
    assert ex.request_headers["Origin"] == "https://evil.test"
    for name in ("Authorization", "X-Custom", "Mcp-Session-Id"):
        assert ex.request_headers[name] == HIDDEN_HEADER
    dumped = ex.model_dump_json()
    for secret in ("operator-secret", "custom-secret", "session-secret"):
        assert secret not in dumped


def test_oauth_token_request_is_not_recorded(serve_raw, raw_server):
    token = json.dumps({"access_token": "live-access-token", "expires_in": 3600})
    client = HTTPClient(
        serve_raw(_echo_server()),
        oauth=OAuthConfig(token_url=raw_server((200, "application/json", token)),
                          client_id="c", client_secret="oauth-secret"))
    client.list_tools()
    assert [e.method for e in client.recorder.exchanges] == ["tools/list"]
    dumped = client.recorder.last.model_dump_json()
    assert "live-access-token" not in dumped and "oauth-secret" not in dumped


def test_oauth_retry_records_both_attempts(raw_server):
    grant = json.dumps({"access_token": "t"})
    ok = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"tools": []}})
    client = HTTPClient(
        raw_server((401, "text/plain", "expired"), (200, "application/json", ok)),
        oauth=OAuthConfig(token_url=raw_server(*[(200, "application/json", grant)] * 2),
                          client_id="c", client_secret="s"))
    client.list_tools()
    assert [e.http_status for e in client.recorder.exchanges] == [401, 200]


# --- stdio ---------------------------------------------------------------
_STDIO = """
import json, sys, time
for line in sys.stdin:
    m = json.loads(line)
    if m["method"] == "hang":
        time.sleep(30)
    if m["method"] == "die":
        sys.exit()
    print("a log line")
    print(json.dumps({"jsonrpc": "2.0", "id": 9999, "result": "stale"}))
    out = {"error": {"code": -1, "message": "bad"}} if m["method"] == "fail" else {"result": {"ok": 1}}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], **out}), flush=True)
"""


@pytest.fixture
def stdio(tmp_path):
    script = tmp_path / "server.py"
    script.write_text(_STDIO)
    with contextlib.closing(StdioClient([sys.executable, str(script)], timeout=5)) as client:
        yield client


def test_stdio_exchange_records_the_matching_response(stdio):
    assert stdio.call("ping", {"a": 1}) == {"ok": 1}
    ex = stdio.recorder.last
    assert ex.transport is Transport.STDIO
    assert (ex.method, ex.params) == ("ping", {"a": 1})
    assert json.loads(ex.response_body) == {"jsonrpc": "2.0", "id": 1, "result": {"ok": 1}}
    assert ex.http_status is None and ex.request_headers == {}


def test_stdio_rpc_error_is_a_recorded_response(stdio):
    with pytest.raises(MCPError, match="bad"):
        stdio.call("fail")
    ex = stdio.recorder.last
    assert ex.error is None
    assert json.loads(ex.response_body)["error"]["message"] == "bad"


@pytest.mark.parametrize(("method", "message"), [("hang", "timed out"), ("die", "closed")])
def test_stdio_failure_is_recorded_without_a_response(stdio, method, message):
    stdio.call("warmup")
    stdio.timeout = 1
    with pytest.raises(MCPError, match=message):
        stdio.call(method)
    ex = stdio.recorder.last
    assert ex.method == method and ex.response_body is None
    assert message in ex.error
