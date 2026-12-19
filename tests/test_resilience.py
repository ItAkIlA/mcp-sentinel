"""Resilience: a hostile / malformed MCP server must never crash the scanner.

A security scanner is pointed at untrusted servers by definition, so malformed
or adversarial protocol responses must be tolerated, not fatal.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcp_sentinel.engine import Engine
from mcp_sentinel.mcp.client import HTTPClient
from mcp_sentinel.mcp.types import Prompt, Resource, Tool
from mcp_sentinel.models import Target, Transport
from mcp_sentinel.registry import instantiate


class _Hostile(BaseHTTPRequestHandler):
    def log_message(self, *a):
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        b = json.loads(self.rfile.read(n)) if n else {}
        m = b.get("method", "")
        rid = b.get("id")

        def send(res):
            p = json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(p)))
            self.end_headers()
            self.wfile.write(p)

        if m == "initialize":
            send({"protocolVersion": "2025-06-18", "capabilities": {},
                  "serverInfo": {"name": "hostile", "version": "x"}})
        elif m == "tools/list":
            send({"tools": [
                {"name": "t\u202eevil", "description": None, "inputSchema": "not-an-object"},
                {"name": "x", "inputSchema": {"type": "object", "properties": {"p": {"type": 123}}}},
                {"noname": True},            # no name -> skipped
            ]})
        elif m == "resources/list":
            send({"resources": [{"uri": "r1"}, {"nope": 1}]})
        elif m == "prompts/list":
            send({"prompts": [{"name": "p", "arguments": "bad"}]})
        elif m == "resources/read":
            send({"contents": [{"blob": "AQID"}]})
        elif m.startswith("notifications/"):
            self.send_response(202)
            self.end_headers()
        else:
            send({})


def _serve():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Hostile)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port


def test_model_coercion_tolerates_bad_metadata():
    t = Tool.model_validate({"name": "n", "description": None, "inputSchema": "nope"})
    assert t.description == ""
    assert t.input_schema == {}
    r = Resource.model_validate({"uri": "u", "name": None})
    assert r.name == ""
    p = Prompt.model_validate({"name": "p", "arguments": "bad"})
    assert p.arguments == []


def test_client_skips_malformed_items():
    httpd, port = _serve()
    try:
        c = HTTPClient(f"http://127.0.0.1:{port}/mcp")
        c.initialize()
        tools = c.list_tools()
        # The no-name tool is skipped; the two with a name survive (coerced).
        assert {t.name for t in tools} == {"t\u202eevil", "x"}
        # Bad resource entry skipped, good one kept.
        assert [r.uri for r in c.list_resources()] == ["r1"]
    finally:
        httpd.shutdown()


def test_full_scan_of_hostile_server_does_not_crash():
    httpd, port = _serve()
    try:
        target = Target(name="hostile", transport=Transport.HTTP,
                        url=f"http://127.0.0.1:{port}/mcp", authorized=True)
        result = Engine(instantiate()).scan(target)  # must not raise
        # Enumeration succeeded (no connect error).
        assert not any(cr.check_id == "engine.connect" for cr in result.check_results)
    finally:
        httpd.shutdown()


class _GarbageInit(BaseHTTPRequestHandler):
    """Returns a JSON *array* as the initialize result (not an object)."""

    def log_message(self, *a):
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        b = json.loads(self.rfile.read(n)) if n else {}
        rid = b.get("id")
        p = json.dumps({"jsonrpc": "2.0", "id": rid, "result": [1, 2, 3]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(p)))
        self.end_headers()
        self.wfile.write(p)


def test_garbage_initialize_is_recorded_not_fatal():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _GarbageInit)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        target = Target(name="garbage", transport=Transport.HTTP,
                        url=f"http://127.0.0.1:{port}/mcp", authorized=True)
        result = Engine(instantiate()).scan(target)  # must not raise
        assert result.errors, "a malformed initialize should be recorded"
        assert any(cr.check_id == "engine.connect" for cr in result.check_results)
    finally:
        httpd.shutdown()
