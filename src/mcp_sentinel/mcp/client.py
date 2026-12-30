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
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel

from mcp_sentinel.logging import get_logger
from mcp_sentinel.mcp.exchange import ExchangeRecorder
from mcp_sentinel.mcp.oauth import OAuthToken, fetch_client_credentials_token
from mcp_sentinel.mcp.types import MCPError, Prompt, Resource, ServerInfo, Tool
from mcp_sentinel.models import Transport

if TYPE_CHECKING:
    from mcp_sentinel.models import OAuthConfig

log = get_logger("mcp.client")

PROTOCOL_VERSION = "2025-06-18"
_CLIENT_INFO = {"name": "mcp-sentinel", "version": "0.1.0"}


def _parse_items(items: Any, model: type[BaseModel]) -> list[Any]:
    """Validate a list of protocol objects, skipping any malformed entry.

    A hostile or buggy server may return items with missing/wrong-typed
    fields. Rather than abort enumeration (and the whole scan), skip the bad
    entries and keep the rest, so the scanner stays usable against exactly the
    untrusted servers it is meant to assess.
    """
    out: list[Any] = []
    if not isinstance(items, list):
        return out
    for item in items:
        try:
            out.append(model.model_validate(item))
        except Exception as e:  # noqa: BLE001 - malformed server data
            log.debug("skipping malformed %s: %s", model.__name__, e)
    return out


class HTTPClient:
    """MCP client for the Streamable HTTP transport.

    Implements the MCP Streamable HTTP transport (JSON-RPC 2.0 over HTTP POST):

    * Sends ``Accept: application/json, text/event-stream`` so the server may
      reply with either a single JSON object or an SSE stream.
    * Parses ``text/event-stream`` responses and extracts the JSON-RPC message
      matching the request id.
    * Captures the ``Mcp-Session-Id`` header returned at ``initialize`` and
      echoes it on every subsequent request.
    * Sends the negotiated ``MCP-Protocol-Version`` header after initialize.

    It remains compatible with simple servers that only return
    ``application/json`` and set no session id.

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
    recorder:
        Where exchanges are recorded; pass one to share it between clients.
    """

    def __init__(
        self,
        url: str,
        auth_token: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        oauth: OAuthConfig | None = None,
        min_interval: float = 0.0,
        recorder: ExchangeRecorder | None = None,
    ) -> None:
        self.recorder = recorder or ExchangeRecorder()
        self.url = url
        self.auth_token = auth_token
        self.extra_headers = headers or {}
        self.timeout = timeout
        self.oauth = oauth
        # Minimum seconds between outbound requests (politeness / rate-limit).
        self.min_interval = max(0.0, min_interval)
        self._last_request_at: float | None = None
        self._oauth_token: OAuthToken | None = None
        self._id = 0
        self.server_info: ServerInfo | None = None
        self.last_status: int | None = None
        # Streamable HTTP session state.
        self.session_id: str | None = None
        self.negotiated_protocol: str | None = None

    def _oauth_access_token(self, force_refresh: bool = False) -> str | None:
        """Return a valid OAuth bearer token, fetching/refreshing as needed."""
        if self.oauth is None:
            return None
        if force_refresh or self._oauth_token is None or self._oauth_token.expired:
            self._oauth_token = fetch_client_credentials_token(
                token_url=self.oauth.token_url,
                client_id=self.oauth.client_id,
                client_secret=self.oauth.client_secret,
                scope=self.oauth.scope,
                audience=self.oauth.audience,
                timeout=self.timeout,
            )
        return self._oauth_token.access_token

    def _default_token(self) -> str | None:
        """The token used when a call does not override it: OAuth if configured."""
        if self.oauth is not None:
            return self._oauth_access_token()
        return self.auth_token

    # -- transport ------------------------------------------------------
    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def _build_headers(self, token: str | None) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            # Streamable HTTP: accept both a JSON object and an SSE stream.
            "Accept": "application/json, text/event-stream",
        }
        headers.update(self.extra_headers)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self.negotiated_protocol:
            headers["MCP-Protocol-Version"] = self.negotiated_protocol
        return headers

    @staticmethod
    def _parse_sse(body: str) -> list[dict[str, Any]]:
        """Extract JSON objects from the ``data:`` fields of an SSE stream."""
        messages: list[dict[str, Any]] = []
        data_lines: list[str] = []

        def flush() -> None:
            if not data_lines:
                return
            payload = "\n".join(data_lines)
            with contextlib.suppress(json.JSONDecodeError):
                messages.append(json.loads(payload))

        for raw_line in body.splitlines():
            if raw_line.startswith(":"):  # SSE comment / keep-alive
                continue
            if raw_line == "":  # event boundary
                flush()
                data_lines = []
                continue
            if raw_line.startswith("data:"):
                data_lines.append(raw_line[5:].lstrip())
        flush()
        return messages

    def _select_response(self, messages: list[dict[str, Any]], rid: Any) -> dict[str, Any]:
        """Pick the JSON-RPC response matching ``rid`` from parsed messages."""
        for m in messages:
            if m.get("id") == rid:
                return m
        # Fall back to the last message carrying a result/error.
        for m in reversed(messages):
            if "result" in m or "error" in m:
                return m
        return messages[-1] if messages else {}

    def _throttle(self) -> None:
        """Sleep so consecutive requests are at least ``min_interval`` apart."""
        if self.min_interval <= 0:
            return
        if self._last_request_at is not None:
            elapsed = time.monotonic() - self._last_request_at
            wait = self.min_interval - elapsed
            if wait > 0:
                time.sleep(wait)
        self._last_request_at = time.monotonic()

    def _send(self, data: bytes, headers: dict[str, str]) -> tuple[int, str, str]:
        """POST ``data``; return (status, content type, body) for any HTTP reply."""
        req = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 (localhost lab/authorized target)
                self.last_status = resp.status
                content_type = resp.headers.get("Content-Type", "")
                # Capture the session id the server assigns (usually at init).
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                return resp.status, content_type, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            self.last_status = e.code
            body = e.read().decode("utf-8", errors="replace")
            return e.code, e.headers.get("Content-Type", ""), body
        except TimeoutError as e:
            # socket.timeout (aliased to TimeoutError) is NOT a URLError
            # subclass, so it must be handled explicitly or it escapes _post.
            raise MCPError(f"request timed out after {self.timeout}s") from e
        except urllib.error.URLError as e:
            # Connection refused / DNS / TLS / a wrapped socket timeout.
            reason = e.reason
            if isinstance(reason, TimeoutError) or "timed out" in str(reason):
                raise MCPError(f"request timed out after {self.timeout}s") from e
            raise MCPError(f"connection failed: {reason}") from e
        except OSError as e:
            # Any other low-level transport error (connection reset, broken
            # pipe, etc.). Normalising here guarantees callers only ever see
            # MCPError from the transport.
            raise MCPError(f"transport error: {e}") from e

    def _post(self, payload: dict[str, Any], auth_token: str | None = "__default__") -> Any:
        self._throttle()
        token = self._default_token() if auth_token == "__default__" else auth_token
        headers = self._build_headers(token)
        data = json.dumps(payload).encode("utf-8")

        started_at, t0 = datetime.now(UTC), time.monotonic()
        status: int | None = None
        body: str | None = None
        error: str | None = None
        try:
            status, content_type, body = self._send(data, headers)
        except Exception as e:
            error = str(e) or type(e).__name__
            raise
        finally:
            self.recorder.record(
                transport=Transport.HTTP, request=json.loads(data), headers=headers,
                started_at=started_at, duration_ms=(time.monotonic() - t0) * 1000,
                http_status=status, body=body, error=error,
            )

        if not 200 <= status < 300:
            # Surface auth failures to callers rather than raising, so the
            # auth check can reason about status codes.
            return {"__http_error__": status, "body": body}
        if not body.strip():
            return {}
        if "text/event-stream" in content_type:
            messages = self._parse_sse(body)
            if not messages:
                raise MCPError("empty or unparseable SSE response")
            return self._select_response(messages, payload.get("id"))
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
        # If an OAuth-authenticated request is rejected as unauthorized, the
        # token may have expired/been revoked: refresh once and retry.
        if (
            isinstance(resp, dict)
            and resp.get("__http_error__") == 401
            and self.oauth is not None
            and auth_token == "__default__"
        ):
            self._oauth_access_token(force_refresh=True)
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
        negotiated = (result or {}).get("protocolVersion")
        # Echo the negotiated protocol version on all subsequent requests, as
        # the Streamable HTTP spec requires.
        self.negotiated_protocol = negotiated or PROTOCOL_VERSION
        self.server_info = ServerInfo(
            name=info.get("name", "unknown"),
            version=info.get("version", "unknown"),
            capabilities=(result or {}).get("capabilities", {}),
            protocol_version=negotiated,
            instructions=(result or {}).get("instructions"),
        )
        # Required post-initialize notification (spec); servers may ignore it.
        with contextlib.suppress(MCPError):
            self._post({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        return self.server_info

    def list_tools(self) -> list[Tool]:
        result = self.call("tools/list") or {}
        return _parse_items(result.get("tools", []), Tool)

    def list_resources(self) -> list[Resource]:
        result = self.call("resources/list") or {}
        return _parse_items(result.get("resources", []), Resource)

    def list_prompts(self) -> list[Prompt]:
        result = self.call("prompts/list") or {}
        return _parse_items(result.get("prompts", []), Prompt)

    def read_resource(self, uri: str) -> list[dict[str, Any]]:
        result = self.call("resources/read", {"uri": uri}) or {}
        contents = result.get("contents", [])
        return contents if isinstance(contents, list) else []

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None,
                  auth_token: str | None = "__default__") -> dict[str, Any]:
        result = self.call(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
            auth_token=auth_token,
        ) or {}
        return result if isinstance(result, dict) else {}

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

    def __init__(self, command: list[str], timeout: float = 15.0,
                 recorder: ExchangeRecorder | None = None) -> None:
        self.recorder = recorder or ExchangeRecorder()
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

    def _readline(self, proc: subprocess.Popen[str], timeout: float) -> str | None:
        """Read one line from the server's stdout with a timeout.

        Returns the line, or ``None`` if ``timeout`` elapsed first. A blocking
        ``readline`` cannot be interrupted portably, so it runs in a daemon
        thread we stop waiting on; the caller terminates the process on
        timeout so the orphaned read cannot corrupt a later call.
        """
        assert proc.stdout is not None
        box: dict[str, str] = {}

        def _read() -> None:
            try:
                box["line"] = proc.stdout.readline()  # type: ignore[union-attr]
            except (ValueError, OSError):
                box["line"] = ""

        th = threading.Thread(target=_read, daemon=True)
        th.start()
        th.join(timeout)
        if th.is_alive():
            return None
        return box.get("line", "")

    def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        proc = self._start()
        assert proc.stdin and proc.stdout
        rid = self._next_id()
        data = json.dumps(
            {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})

        started_at, t0 = datetime.now(UTC), time.monotonic()
        line: str | None = None
        error: str | None = None
        try:
            line, resp = self._exchange(proc, data, rid)
        except Exception as e:
            error = str(e) or type(e).__name__
            raise
        finally:
            self.recorder.record(
                transport=Transport.STDIO, request=json.loads(data),
                started_at=started_at, duration_ms=(time.monotonic() - t0) * 1000,
                body=line, error=error,
            )

        if resp.get("error"):
            err = resp["error"]
            raise MCPError(err.get("message", "rpc error"), code=err.get("code"))
        return resp.get("result")

    def _exchange(self, proc: subprocess.Popen[str], data: str,
                  rid: int) -> tuple[str, dict[str, Any]]:
        """Send one message; return the matching reply, raw and parsed."""
        assert proc.stdin
        try:
            proc.stdin.write(data + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, ValueError, OSError) as e:
            raise MCPError(f"stdio write failed (server not running?): {e}") from e

        deadline = time.monotonic() + self.timeout
        # Read until we get a matching id (skip notifications), bounded by the
        # per-call deadline.
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.close()
                raise MCPError(f"stdio request timed out after {self.timeout}s")
            line = self._readline(proc, remaining)
            if line is None:
                self.close()
                raise MCPError(f"stdio request timed out after {self.timeout}s")
            if line == "":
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
            return line, resp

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
        return _parse_items(result.get("tools", []), Tool)

    def list_resources(self) -> list[Resource]:
        result = self.call("resources/list") or {}
        return _parse_items(result.get("resources", []), Resource)

    def list_prompts(self) -> list[Prompt]:
        result = self.call("prompts/list") or {}
        return _parse_items(result.get("prompts", []), Prompt)

    def read_resource(self, uri: str) -> list[dict[str, Any]]:
        result = self.call("resources/read", {"uri": uri}) or {}
        contents = result.get("contents", [])
        return contents if isinstance(contents, list) else []

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        result = self.call("tools/call", {"name": name, "arguments": arguments or {}}) or {}
        return result if isinstance(result, dict) else {}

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
