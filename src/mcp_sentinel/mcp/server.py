"""A tiny MCP server library used to build the lab targets.

It implements the same JSON-RPC subset the client speaks, over HTTP, with an
optional bearer-token auth gate. It is deliberately small and dependency-free
(stdlib ``http.server``) so the vulnerable lab servers stay easy to read and
reproduce.

This library is for building *test targets* in isolated labs. It is not meant
to be a production MCP server.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

JsonDict = dict[str, Any]
ToolFunc = Callable[[JsonDict], Any]


class ToolSpec:
    def __init__(self, name: str, func: ToolFunc, description: str,
                 input_schema: JsonDict | None, annotations: JsonDict | None = None) -> None:
        self.name = name
        self.annotations = annotations
        self.func = func
        self.description = description
        self.input_schema = input_schema or {"type": "object", "properties": {}}


class MCPServer:
    """Register tools/resources, then serve over HTTP.

    Parameters
    ----------
    name, version:
        Reported back in ``initialize``.
    require_auth:
        When set, requests must present ``Authorization: Bearer <token>``.
    protected_methods:
        Methods that require auth when ``require_auth`` is on. Defaults to all
        methods except ``initialize``. A deliberately broken server can shrink
        this set to model a broken-auth target.
    instructions:
        Optional server instructions string returned by ``initialize`` (a
        common place for prompt-injection payloads in the wild).
    """

    def __init__(
        self,
        name: str,
        version: str = "0.1.0",
        require_auth: bool = False,
        token: str | None = None,
        protected_methods: set[str] | None = None,
        instructions: str | None = None,
        allowed_origins: set[str] | None = None,
    ) -> None:
        self.name = name
        self.version = version
        self.require_auth = require_auth
        self.token = token
        self.protected_methods = protected_methods
        self.instructions = instructions
        # When set, requests carrying an Origin header not in this allow-list
        # are rejected (DNS-rebinding protection, per the MCP spec).
        self.allowed_origins = allowed_origins
        self._tools: dict[str, ToolSpec] = {}
        self._resources: dict[str, JsonDict] = {}
        self._prompts: list[JsonDict] = []
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- registration ---------------------------------------------------
    def tool(self, description: str = "", input_schema: JsonDict | None = None):
        def deco(fn: ToolFunc) -> ToolFunc:
            self._tools[fn.__name__] = ToolSpec(fn.__name__, fn, description, input_schema)
            return fn

        return deco

    def add_tool(self, name: str, func: ToolFunc, description: str = "",
                 input_schema: JsonDict | None = None,
                 annotations: JsonDict | None = None) -> None:
        self._tools[name] = ToolSpec(name, func, description, input_schema, annotations)

    def add_resource(self, uri: str, text: str, mime: str = "text/plain",
                     name: str | None = None, description: str = "") -> None:
        self._resources[uri] = {
            "uri": uri,
            "name": name or uri,
            "description": description,
            "mimeType": mime,
            "text": text,
        }

    def add_prompt(self, name: str, description: str = "",
                   arguments: list[JsonDict] | None = None) -> None:
        self._prompts.append(
            {"name": name, "description": description, "arguments": arguments or []}
        )

    # -- request handling ----------------------------------------------
    def _is_protected(self, method: str) -> bool:
        if not self.require_auth:
            return False
        if self.protected_methods is None:
            return method != "initialize"
        return method in self.protected_methods

    def _auth_ok(self, headers: Any) -> bool:
        header = headers.get("Authorization", "")
        return header == f"Bearer {self.token}"

    def handle_message(self, msg: JsonDict, headers: Any) -> tuple[int, JsonDict | None]:
        """Process one JSON-RPC message. Returns (http_status, response)."""
        method = msg.get("method", "")
        mid = msg.get("id")

        # DNS-rebinding protection: reject a disallowed Origin before anything else.
        if self.allowed_origins is not None:
            origin = headers.get("Origin")
            if origin is not None and origin not in self.allowed_origins:
                return 403, self._error(mid, -32002, "forbidden origin")

        if self._is_protected(method) and not self._auth_ok(headers):
            # 401 models transport-level auth enforcement.
            return 401, self._error(mid, -32001, "unauthorized")

        try:
            result = self._dispatch(method, msg.get("params") or {})
        except KeyError as e:
            return 200, self._error(mid, -32601, f"method not found: {e}")
        except _ToolError as e:
            return 200, {"jsonrpc": "2.0", "id": mid,
                         "result": {"content": [{"type": "text", "text": str(e)}],
                                    "isError": True}}
        if result is None and method.startswith("notifications/"):
            return 202, None
        return 200, {"jsonrpc": "2.0", "id": mid, "result": result}

    def _dispatch(self, method: str, params: JsonDict) -> Any:
        if method == "initialize":
            caps: JsonDict = {}
            if self._tools:
                caps["tools"] = {}
            if self._resources:
                caps["resources"] = {}
            if self._prompts:
                caps["prompts"] = {}
            out = {
                "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": caps,
                "serverInfo": {"name": self.name, "version": self.version},
            }
            if self.instructions:
                out["instructions"] = self.instructions
            return out
        if method.startswith("notifications/"):
            return None
        if method == "tools/list":
            return {"tools": [
                {"name": t.name, "description": t.description, "inputSchema": t.input_schema,
                 **({"annotations": t.annotations} if t.annotations else {})}
                for t in self._tools.values()
            ]}
        if method == "resources/list":
            return {"resources": [
                {k: v for k, v in r.items() if k != "text"} for r in self._resources.values()
            ]}
        if method == "prompts/list":
            return {"prompts": self._prompts}
        if method == "resources/read":
            uri = params.get("uri", "")
            res = self._resources.get(uri)
            if not res:
                raise _ToolError(f"resource not found: {uri}")
            return {"contents": [{"uri": uri, "mimeType": res["mimeType"], "text": res["text"]}]}
        if method == "tools/call":
            tname = params.get("name", "")
            spec = self._tools.get(tname)
            if not spec:
                raise _ToolError(f"unknown tool: {tname}")
            output = spec.func(params.get("arguments") or {})
            if isinstance(output, dict) and "content" in output:
                return output
            return {"content": [{"type": "text", "text": str(output)}], "isError": False}
        raise KeyError(method)

    @staticmethod
    def _error(mid: Any, code: int, message: str) -> JsonDict:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}

    # -- lifecycle ------------------------------------------------------
    def serve(self, host: str = "127.0.0.1", port: int = 0) -> tuple[str, int]:
        """Start the server in a background thread. Returns (host, port)."""
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:  # silence
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length) if length else b""
                try:
                    msg = json.loads(raw.decode("utf-8")) if raw else {}
                except json.JSONDecodeError:
                    self._send(400, {"error": "invalid json"})
                    return
                status, resp = server.handle_message(msg, self.headers)
                if resp is None:
                    self.send_response(status)
                    self.end_headers()
                    return
                self._send(status, resp)

            def _send(self, status: int, body: JsonDict) -> None:
                data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        addr = self._httpd.server_address
        bound_host, bound_port = str(addr[0]), int(addr[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return bound_host, bound_port

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None

    def run_forever(self, host: str = "127.0.0.1", port: int = 9100) -> None:
        """Blocking run, for use as a standalone script / container entrypoint."""
        h, p = self.serve(host, port)
        print(f"[{self.name}] listening on http://{h}:{p}/mcp  (auth={'on' if self.require_auth else 'off'})")
        try:
            while True:
                threading.Event().wait(3600)
        except KeyboardInterrupt:  # pragma: no cover
            self.stop()


class _ToolError(Exception):
    """Raised by a tool to signal an MCP tool error (isError=true)."""


# Public alias for lab servers.
ToolError = _ToolError
