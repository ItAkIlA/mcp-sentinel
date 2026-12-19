"""Regression tests: transport errors must normalize to MCPError, never crash.

Covers the bug where a socket timeout (``TimeoutError``, not a ``URLError``
subclass) escaped ``HTTPClient._post`` and propagated out of the engine.
"""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from mcp_sentinel.engine import Engine
from mcp_sentinel.mcp.client import HTTPClient
from mcp_sentinel.mcp.types import MCPError
from mcp_sentinel.models import Target, Transport
from mcp_sentinel.registry import instantiate


def _serve(handler) -> tuple[ThreadingHTTPServer, int]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port


def test_timeout_raises_mcperror():
    class Slow(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_POST(self):
            time.sleep(3)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    httpd, port = _serve(Slow)
    try:
        client = HTTPClient(f"http://127.0.0.1:{port}/mcp", timeout=1)
        with pytest.raises(MCPError) as exc:
            client.call("tools/list")
        assert "timed out" in str(exc.value)
    finally:
        httpd.shutdown()


def test_connection_refused_raises_mcperror():
    # Port 9 (discard) is reserved and refuses on loopback.
    client = HTTPClient("http://127.0.0.1:9/mcp", timeout=2)
    with pytest.raises(MCPError):
        client.call("tools/list")


def test_malformed_body_raises_mcperror():
    class Bad(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_POST(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"not json <<<")

    httpd, port = _serve(Bad)
    try:
        client = HTTPClient(f"http://127.0.0.1:{port}/mcp")
        with pytest.raises(MCPError) as exc:
            client.call("tools/list")
        assert "invalid JSON" in str(exc.value)
    finally:
        httpd.shutdown()


def test_engine_records_timeout_without_crashing():
    """A connect-time timeout must become an engine.connect error, not a crash."""

    class Slow(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_POST(self):
            time.sleep(3)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

    httpd, port = _serve(Slow)
    try:
        target = Target(name="slow", transport=Transport.HTTP,
                        url=f"http://127.0.0.1:{port}/mcp", authorized=True)
        engine = Engine(instantiate(include=["discovery.enumerate"]), timeout=1)
        result = engine.scan(target)  # must not raise
        assert result.errors, "expected a recorded connect error"
        assert any("timed out" in e for e in result.errors)
        # No findings could be produced.
        assert result.findings == []
    finally:
        httpd.shutdown()
