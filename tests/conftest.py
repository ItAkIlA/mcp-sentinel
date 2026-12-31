"""Shared pytest fixtures: run lab servers on loopback and yield targets."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator

import pytest
from lab.servers import poisoned_tools_server, secure_server, vulnerable_server

from mcp_sentinel.engine import Engine
from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.models import ScanResult, Target, Transport
from mcp_sentinel.registry import instantiate

logging.disable(logging.INFO)


@pytest.fixture
def run_scan():
    """Return a helper that scans a target with the selected checks."""

    def _run(target: Target, include: list[str] | None = None,
             passive: bool = False) -> ScanResult:
        checks = instantiate(include=include, passive_only=passive)
        return Engine(checks).scan(target)

    return _run


@pytest.fixture
def serve() -> Iterator[Callable[..., Target]]:
    """Factory fixture: start a server, return a Target, clean up afterwards.

    Every tool of the server is allowed unless ``allow_tools`` says otherwise:
    most tests are about what a check does once it may call a tool.
    """
    servers: list[MCPServer] = []

    def _serve(server: MCPServer, *, authorized: bool = True,
               auth_token: str | None = None, name: str = "test",
               allow_tools: list[str] | None = None) -> Target:
        host, port = server.serve("127.0.0.1", 0)
        servers.append(server)
        return Target(
            name=name,
            transport=Transport.HTTP,
            url=f"http://{host}:{port}/mcp",
            authorized=authorized,
            auth_token=auth_token,
            allow_active_tools=list(server._tools) if allow_tools is None else allow_tools,
        )

    yield _serve
    for s in servers:
        s.stop()


@pytest.fixture
def serve_raw() -> Iterator[Callable[[MCPServer], str]]:
    """Factory: start any MCPServer, return its URL string, clean up after."""
    servers: list[MCPServer] = []

    def _serve(server: MCPServer) -> str:
        host, port = server.serve("127.0.0.1", 0)
        servers.append(server)
        return f"http://{host}:{port}/mcp"

    yield _serve
    for s in servers:
        s.stop()


@pytest.fixture
def vuln_target(serve) -> Target:
    return serve(vulnerable_server.build(), name="vuln")


@pytest.fixture
def poisoned_target(serve) -> Target:
    return serve(poisoned_tools_server.build(), name="poisoned")


@pytest.fixture
def secure_target(serve) -> Target:
    return serve(secure_server.build(), auth_token=secure_server.AUTH_TOKEN, name="secure")
