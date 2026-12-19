"""Unit tests for the Streamable HTTP transport behaviour.

Uses a stdlib mock server (no SDK needed) to verify SSE parsing, Mcp-Session-Id
capture/echo, MCP-Protocol-Version propagation, and the plain-JSON fallback.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcp_sentinel.mcp.client import HTTPClient


class _Recorder:
    def __init__(self):
        self.seen_headers: list[dict[str, str]] = []


def _make_sse_server(recorder: _Recorder, *, sse: bool = True, session: str | None = "sess-123"):
    def rpc_result(method, rid):
        if method == "initialize":
            return {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "sse-mock", "version": "1.0"}}
        if method == "tools/list":
            return {"tools": [{"name": "t1", "description": "d",
                               "inputSchema": {"type": "object", "properties": {}}}]}
        return {}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n)) if n else {}
            # Store header keys lowercased: HTTP headers are case-insensitive
            # and urllib may re-case them on the wire.
            recorder.seen_headers.append({k.lower(): v for k, v in self.headers.items()})
            method = body.get("method", "")
            rid = body.get("id")
            if method.startswith("notifications/"):
                self.send_response(202)
                self.end_headers()
                return
            msg = {"jsonrpc": "2.0", "id": rid, "result": rpc_result(method, rid)}
            if sse:
                payload = f": keep-alive\nevent: message\ndata: {json.dumps(msg)}\n\n".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                if method == "initialize" and session:
                    self.send_header("Mcp-Session-Id", session)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                payload = json.dumps(msg).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                if method == "initialize" and session:
                    self.send_header("Mcp-Session-Id", session)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port


def test_sse_response_is_parsed():
    rec = _Recorder()
    httpd, port = _make_sse_server(rec, sse=True)
    try:
        c = HTTPClient(f"http://127.0.0.1:{port}/mcp")
        info = c.initialize()
        assert info.name == "sse-mock"
        tools = c.list_tools()
        assert [t.name for t in tools] == ["t1"]
    finally:
        httpd.shutdown()


def test_session_id_captured_and_echoed():
    rec = _Recorder()
    httpd, port = _make_sse_server(rec, sse=True, session="sess-123")
    try:
        c = HTTPClient(f"http://127.0.0.1:{port}/mcp")
        c.initialize()
        assert c.session_id == "sess-123"
        c.list_tools()
        # The request AFTER initialize must carry the session id + protocol ver
        # (header keys compared case-insensitively; stored lowercased above).
        last = rec.seen_headers[-1]
        assert last.get("mcp-session-id") == "sess-123"
        assert last.get("mcp-protocol-version") == "2025-06-18"
        # And Accept must advertise both content types.
        assert "text/event-stream" in last.get("accept", "")
        assert "application/json" in last.get("accept", "")
    finally:
        httpd.shutdown()


def test_plain_json_fallback_still_works():
    rec = _Recorder()
    httpd, port = _make_sse_server(rec, sse=False, session=None)
    try:
        c = HTTPClient(f"http://127.0.0.1:{port}/mcp")
        info = c.initialize()
        assert info.name == "sse-mock"
        assert c.session_id is None  # server set none
        assert [t.name for t in c.list_tools()] == ["t1"]
    finally:
        httpd.shutdown()


def test_sse_parser_handles_multiline_and_comments():
    # Multi-line data fields are joined with newlines; comments ignored.
    body = (
        ": comment line\n"
        "event: message\n"
        'data: {"jsonrpc":"2.0","id":1,\n'
        'data: "result":{"ok":true}}\n'
        "\n"
    )
    msgs = HTTPClient._parse_sse(body)
    assert msgs == [{"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}]


def test_select_response_matches_id():
    msgs = [
        {"jsonrpc": "2.0", "method": "notifications/progress"},
        {"jsonrpc": "2.0", "id": 7, "result": {"ok": True}},
    ]
    c = HTTPClient("http://127.0.0.1:1/mcp")
    assert c._select_response(msgs, 7) == {"jsonrpc": "2.0", "id": 7, "result": {"ok": True}}
