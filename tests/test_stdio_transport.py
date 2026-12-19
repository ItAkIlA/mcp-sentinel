"""Integration tests for the stdio transport (StdioClient).

Each test writes a small standalone stdio MCP server script to a temp dir and
drives it through StdioClient, covering initialization, discovery, tool calls,
interleaved non-JSON output, timeouts, and process termination.
"""

from __future__ import annotations

import sys
import textwrap

import pytest

from mcp_sentinel.mcp.client import StdioClient
from mcp_sentinel.mcp.types import MCPError

GOOD_SERVER = textwrap.dedent(
    """
    import json, sys
    def send(o): sys.stdout.write(json.dumps(o)+"\\n"); sys.stdout.flush()
    for line in sys.stdin:
        line=line.strip()
        if not line: continue
        m=json.loads(line); mid=m.get("id"); meth=m.get("method")
        if meth=="initialize":
            send({"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2025-06-18",
                 "capabilities":{"tools":{}},"serverInfo":{"name":"stdio-demo","version":"3.1"}}})
        elif meth=="tools/list":
            send({"jsonrpc":"2.0","id":mid,"result":{"tools":[
                 {"name":"ping","description":"ping","inputSchema":{"type":"object",
                  "properties":{"x":{"type":"string"}}}}]}})
        elif meth=="tools/call":
            a=m.get("params",{}).get("arguments",{})
            send({"jsonrpc":"2.0","id":mid,"result":{"content":[
                 {"type":"text","text":"pong:"+a.get("x","")}],"isError":False}})
        elif meth and meth.startswith("notifications/"):
            pass
        else:
            send({"jsonrpc":"2.0","id":mid,"error":{"code":-32601,"message":"method not found"}})
    """
)

# Emits a log line (non-JSON) and a JSON line with the WRONG id before the
# correct response, exercising the skip-until-matching-id logic.
NOISY_SERVER = textwrap.dedent(
    """
    import json, sys
    def send_raw(s): sys.stdout.write(s+"\\n"); sys.stdout.flush()
    for line in sys.stdin:
        line=line.strip()
        if not line: continue
        m=json.loads(line); mid=m.get("id")
        send_raw("INFO starting up (this is not json)")
        send_raw(json.dumps({"jsonrpc":"2.0","id":9999,"result":{"stale":True}}))
        send_raw(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"ok":True}}))
    """
)

HANG_SERVER = textwrap.dedent(
    """
    import sys, time
    for line in sys.stdin:
        time.sleep(30)   # never responds
    """
)

EXIT_SERVER = textwrap.dedent(
    """
    import sys
    sys.exit(0)          # dies immediately, before any I/O
    """
)


def _write(tmp_path, name, body):
    p = tmp_path / name
    p.write_text(body)
    return [sys.executable, str(p)]


def test_stdio_initialize(tmp_path):
    client = StdioClient(_write(tmp_path, "s.py", GOOD_SERVER))
    try:
        info = client.initialize()
        assert info.name == "stdio-demo"
        assert info.version == "3.1"
    finally:
        client.close()


def test_stdio_discovery_and_call(tmp_path):
    client = StdioClient(_write(tmp_path, "s.py", GOOD_SERVER))
    try:
        client.initialize()
        tools = client.list_tools()
        assert [t.name for t in tools] == ["ping"]
        out = client.call_tool("ping", {"x": "hello"})
        assert out["content"][0]["text"] == "pong:hello"
    finally:
        client.close()


def test_stdio_rpc_error(tmp_path):
    client = StdioClient(_write(tmp_path, "s.py", GOOD_SERVER))
    try:
        client.initialize()
        with pytest.raises(MCPError):
            client.call("does/notexist")
    finally:
        client.close()


def test_stdio_skips_noise_and_stale_ids(tmp_path):
    client = StdioClient(_write(tmp_path, "s.py", NOISY_SERVER))
    try:
        result = client.call("anything")
        assert result == {"ok": True}
    finally:
        client.close()


def test_stdio_timeout(tmp_path):
    client = StdioClient(_write(tmp_path, "s.py", HANG_SERVER), timeout=1)
    try:
        with pytest.raises(MCPError) as e:
            client.call("initialize")
        assert "timed out" in str(e.value)
    finally:
        client.close()


def test_stdio_process_terminates_early(tmp_path):
    client = StdioClient(_write(tmp_path, "s.py", EXIT_SERVER), timeout=3)
    try:
        with pytest.raises(MCPError) as e:
            client.call("initialize")
        # Either the write fails or the read sees EOF — both are MCPError.
        assert "closed" in str(e.value) or "write failed" in str(e.value)
    finally:
        client.close()


def test_stdio_close_is_idempotent(tmp_path):
    client = StdioClient(_write(tmp_path, "s.py", GOOD_SERVER))
    client.initialize()
    client.close()
    client.close()  # must not raise
