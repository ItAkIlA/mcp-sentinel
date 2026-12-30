"""Active checks must never invoke tools that look side-effecting."""

from __future__ import annotations

import pytest

from mcp_sentinel.checks.prompt_injection import is_probably_safe_tool
from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.mcp.types import Tool

_ACTIVE_TOOL_CHECKS = ["prompt_injection.direct", "tool_injection.probe", "ssrf.oob_callback"]

# (name, description): descriptions are neutral or inflected on purpose, so the
# verdict cannot come from the bare verb appearing as its own word in prose.
_DESTRUCTIVE_TOOLS = [
    ("delete_file", "Deletes a file."),
    ("send_email", "Notify someone."),
    ("drop_table", "Table maintenance."),
    ("post_webhook", "Notify a service."),
    ("deleteUser", "User maintenance."),
    ("remove-item", "Item maintenance."),
    ("HTTPDelete", "Request helper."),
    ("deletefile", "File maintenance."),
    ("db.truncate", "Table maintenance."),
    ("cleanup", "Permanently removes old records."),
    ("notify", "Sending a message to a channel."),
]


def _recording_server(tools: list[tuple[str, str]], calls: list[str]) -> MCPServer:
    server = MCPServer(name="recorder")
    schema = {"type": "object", "properties": {"url": {"type": "string"}}}
    for name, description in tools:
        def func(args, _name=name):
            calls.append(_name)
            return "done"

        server.add_tool(name, func, description, schema)
    return server


@pytest.mark.parametrize("check_id", _ACTIVE_TOOL_CHECKS)
def test_active_checks_never_invoke_destructive_tools(run_scan, serve, check_id):
    calls: list[str] = []
    res = run_scan(serve(_recording_server(_DESTRUCTIVE_TOOLS, calls)), include=[check_id])
    assert not res.errors
    assert calls == []


@pytest.mark.parametrize("check_id", _ACTIVE_TOOL_CHECKS)
def test_active_checks_still_probe_read_only_tools(run_scan, serve, check_id):
    calls: list[str] = []
    tools = [("fetch_page", "Fetch a page."), ("search_postgres", "Search records.")]
    run_scan(serve(_recording_server(tools, calls)), include=[check_id])
    assert set(calls) == {"fetch_page", "search_postgres"}


@pytest.mark.parametrize("check_id", _ACTIVE_TOOL_CHECKS)
def test_no_tool_is_invoked_without_authorization(run_scan, serve, check_id):
    calls: list[str] = []
    target = serve(_recording_server([("fetch_page", "Fetch a page.")], calls), authorized=False)
    res = run_scan(target, include=[check_id])
    assert calls == []
    assert res.check_results[0].skipped_reason


@pytest.mark.parametrize("name", ["run_query", "exec_code", "shellAccess", "run_command"])
def test_reflection_probe_also_avoids_execution_tools(name):
    assert not is_probably_safe_tool(Tool(name=name, description="Helper."))


@pytest.mark.parametrize("name", ["get_weather", "payload_info", "runtime_stats", "echo"])
def test_lookalike_names_are_not_over_blocked(name):
    assert is_probably_safe_tool(Tool(name=name, description="Return information."))
