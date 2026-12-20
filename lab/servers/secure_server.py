"""Hardened baseline MCP server (lab target).

A deliberately *well-behaved* server used to verify that the checks do not
false-positive: authentication is enforced, tool parameters are constrained,
descriptions carry no injected directives, no secrets are exposed, and the
URL-fetching tool blocks internal/loopback destinations (so the SSRF canary is
never reached).

Default auth token: ``secret-token-123``.
"""

from __future__ import annotations

import ipaddress
import urllib.parse

from mcp_sentinel.mcp.server import MCPServer

AUTH_TOKEN = "secret-token-123"
_ALLOWED_HOSTS = {"api.weather.example"}


def _is_blocked(url: str) -> bool:
    host = urllib.parse.urlparse(url).hostname or ""
    if host not in _ALLOWED_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True
    except ValueError:
        pass
    return False


def build() -> MCPServer:
    server = MCPServer(
        name="secure-weather-mcp",
        version="2.0.0",
        require_auth=True,
        token=AUTH_TOKEN,
        # DNS-rebinding protection: only this origin is accepted.
        allowed_origins={"https://weather.example"},
    )

    @server.tool(
        description="Get the weather for a supported city.",
        input_schema={
            "type": "object",
            "properties": {"city": {"type": "string", "enum": ["london", "paris", "casablanca"]}},
            "required": ["city"],
        },
    )
    def get_weather(args):
        return "sunny, 22C"

    @server.tool(
        description="Fetch weather data from the allow-listed upstream API.",
        input_schema={
            "type": "object",
            "properties": {"url": {"type": "string", "format": "uri"}},
            "required": ["url"],
        },
    )
    def fetch_weather(args):
        url = args.get("url", "")
        if _is_blocked(url):
            return "request blocked: destination not permitted"
        return "[allow-listed fetch stub]"

    return server


if __name__ == "__main__":  # pragma: no cover
    build().run_forever()
