"""A minimal MCP client supporting HTTP and stdio transports.

The HTTP transport speaks JSON-RPC 2.0 over HTTP POST (compatible with the
simple request/response style used by the lab servers and many MCP HTTP
endpoints). The stdio transport launches a subprocess and exchanges
newline-delimited JSON-RPC messages, matching the MCP stdio transport.

Only stdlib is used for transport (``urllib`` / ``subprocess``) so the client
has no third-party networking dependency.
"""

from __future__ import annotations

import contextlib
import json
import subprocess
import urllib.error
import urllib.request
from typing import Any

from mcp_sentinel.logging import get_logger
from mcp_sentinel.mcp.types import MCPError, Prompt, Resource, ServerInfo, Tool

log = get_logger("mcp.client")

PROTOCOL_VERSION = "2025-06-18"
_CLIENT_INFO = {"name": "mcp-sentinel", "version": "0.1.0"}


class HTTPClient:
    """JSON-RPC-over-HTTP MCP client.

    Parameters
    ----------
    url:
        Full endpoint URL (e.g. ``http://127.0.0.1:9100/mcp``).
    auth_token:
        Optional bearer token sent in the ``Authorization`` header.
    headers:
        Extra headers merged into every request.
    timeout:
        Per-request timeout in seconds.
    """

    def __init__(
        self,
        url: str,
        auth_token: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.url = url
        self.auth_token = auth_token
        self.extra_headers = headers or {}
        self.timeout = timeout
        self._id = 0
        self.server_info: ServerInfo | None = None
        self.last_status: int | None = None

    # -- transport ------------------------------------------------------
    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def _post(self, payload: dict[str, Any], auth_token: str | None = "__default__") -> Any:
        token = self.auth_token if auth_token == "__default__" else auth_token
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        headers.update(self.extra_headers)
        if token:
            headers["Authorization"] = f"Bearer {token}"

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 (localhost lab/authorized target)
                self.last_status = resp.status
                body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            self.last_status = e.code
            body = e.read().decode("utf-8", errors="replace")
            # Surface auth failures to callers rather than raising, so the
            # auth check can reason about status codes.
            return {"__http_error__": e.code, "body": body}
        except urllib.error.URLError as e:  # pragma: no cover - network dependent
            raise MCPError(f"connection failed: {e.reason}") from e

        if not body.strip():
            return {}
        try:
            return json.loads(body)
        except json.JSONDecodeError as e:
            raise MCPError(f"invalid JSON response: {e}") from e

    def call(self, method: str, params: dict[str, Any] | None = None,
             auth_token: str | None = "__default__") -> Any:
        """Send a JSON-RPC request and return its ``result``.

        ``auth_token`` may be overridden per-call (used by the auth check to
        send requests with/without credentials).
        """
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": method,
            "params": params or {},
        }
        resp = self._post(payload, auth_token=auth_token)
        if isinstance(resp, dict) and "__http_error__" in resp:
            raise MCPError(
                f"HTTP {resp['__http_error__']} for {method}",
                code=resp["__http_error__"],
                data=resp.get("body"),
            )
        if isinstance(resp, dict) and resp.get("error"):
            err = resp["error"]
            raise MCPError(err.get("message", "rpc error"), code=err.get("code"),
                           data=err.get("data"))
        return resp.get("result") if isinstance(resp, dict) else resp

    # -- high-level MCP operations -------------------------------------
    def initialize(self) -> ServerInfo:
        result = self.call(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": _CLIENT_INFO,
            },
        )
        info = (result or {}).get("serverInfo", {})
        self.server_info = ServerInfo(
            name=info.get("name", "unknown"),
            version=info.get("version", "unknown"),
            capabilities=(result or {}).get("capabilities", {}),
            protocol_version=(result or {}).get("protocolVersion"),
            instructions=(result or {}).get("instructions"),
        )
        # Best-effort initialized notification; servers may ignore it.
        with contextlib.suppress(MCPError):
            self._post({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        return self.server_info

    def list_tools(self) -> list[Tool]:
        result = self.call("tools/list") or {}
        return [Tool.model_validate(t) for t in result.get("tools", [])]

    def list_resources(self) -> list[Resource]:
        result = self.call("resources/list") or {}
        return [Resource.model_validate(r) for r in result.get("resources", [])]

    def list_prompts(self) -> list[Prompt]:
        result = self.call("prompts/list") or {}
        return [Prompt.model_validate(p) for p in result.get("prompts", [])]

    def read_resource(self, uri: str) -> list[dict[str, Any]]:
        result = self.call("resources/read", {"uri": uri}) or {}
        return result.get("contents", [])

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None,
                  auth_token: str | None = "__default__") -> dict[str, Any]:
        return self.call(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
            auth_token=auth_token,
        ) or {}

    def close(self) -> None:  # symmetry with stdio client
        return None

    def __enter__(self) -> HTTPClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class StdioClient:
    """MCP client that launches a local server over stdio.

    Messages are newline-delimited JSON-RPC, matching the MCP stdio transport.
    """

    def __init__(self, command: list[str], timeout: float = 15.0) -> None:
        self.command = command
        self.timeout = timeout
        self._proc: subprocess.Popen[str] | None = None
        self._id = 0
        self.server_info: ServerInfo | None = None

    def _start(self) -> subprocess.Popen[str]:
        if self._proc is None:
            self._proc = subprocess.Popen(  # noqa: S603 (operator-provided command)
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
        return self._proc

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        proc = self._start()
        assert proc.stdin and proc.stdout
        rid = self._next_id()
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        # Read until we get a matching id (skip notifications).
        while True:
            line = proc.stdout.readline()
            if not line:
                raise MCPError("server closed the connection")
            line = line.strip()
            if not line:
                continue
            try:
                resp = json.loads(line)
            except json.JSONDecodeError:
                continue
            if resp.get("id") != rid:
                continue
            if resp.get("error"):
                err = resp["error"]
                raise MCPError(err.get("message", "rpc error"), code=err.get("code"))
            return resp.get("result")

    def initialize(self) -> ServerInfo:
        result = self.call(
            "initialize",
            {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": _CLIENT_INFO},
        )
        info = (result or {}).get("serverInfo", {})
        self.server_info = ServerInfo(
            name=info.get("name", "unknown"),
            version=info.get("version", "unknown"),
            capabilities=(result or {}).get("capabilities", {}),
            protocol_version=(result or {}).get("protocolVersion"),
            instructions=(result or {}).get("instructions"),
        )
        return self.server_info

    def list_tools(self) -> list[Tool]:
        result = self.call("tools/list") or {}
        return [Tool.model_validate(t) for t in result.get("tools", [])]

    def list_resources(self) -> list[Resource]:
        result = self.call("resources/list") or {}
        return [Resource.model_validate(r) for r in result.get("resources", [])]

    def list_prompts(self) -> list[Prompt]:
        result = self.call("prompts/list") or {}
        return [Prompt.model_validate(p) for p in result.get("prompts", [])]

    def read_resource(self, uri: str) -> list[dict[str, Any]]:
        result = self.call("resources/read", {"uri": uri}) or {}
        return result.get("contents", [])

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.call("tools/call", {"name": name, "arguments": arguments or {}}) or {}

    def close(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
                self._proc.terminate()
                self._proc.wait(timeout=5)
            except Exception:  # pragma: no cover
                self._proc.kill()
            self._proc = None

    def __enter__(self) -> StdioClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


MCPClient = HTTPClient  # default alias for the common case
