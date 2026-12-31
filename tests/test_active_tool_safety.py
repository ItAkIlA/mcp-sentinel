"""Active checks must never invoke tools that look side-effecting.

The ``serve`` fixture allows every tool of the server, so these tests also show
that allowing a tool by name does not override the filter.
"""

from __future__ import annotations

import pytest

from mcp_sentinel.checks.safety import refusal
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


def is_probably_safe_tool(tool: Tool) -> bool:
    """What ``prompt_injection.direct`` may call once the operator allowed it."""
    return refusal(tool, {tool.name}, avoid_execution=True) is None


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


@pytest.mark.parametrize(
    "name",
    ["get_weather", "payload_info", "runtime_stats", "echo", "list_commits", "get_settings",
     "committee_info", "list_orders"],
)
def test_lookalike_names_are_not_over_blocked(name):
    assert is_probably_safe_tool(Tool(name=name, description="Return information."))


# Names and descriptions as advertised by mcp-server-git 2026.12.25 and
# server-filesystem 2.6.0. An authorized scan of both called every one of them.
_REAL_MUTATING_TOOLS = [
    ("git_add", "Adds file contents to the staging area"),
    ("git_commit", "Records changes to the repository"),
    ("git_checkout", "Switches branches"),
    ("git_merge", "Merges a branch into the current branch."),
    ("move_file", "Move or rename files and directories."),
]


@pytest.mark.parametrize("check_id", _ACTIVE_TOOL_CHECKS)
def test_mutating_tools_of_real_servers_are_never_invoked(run_scan, serve, check_id):
    calls: list[str] = []
    res = run_scan(serve(_recording_server(_REAL_MUTATING_TOOLS, calls)), include=[check_id])
    assert not res.errors
    assert calls == []


@pytest.mark.parametrize("hints", [{"readOnlyHint": False}, {"destructiveHint": True},
                                   {"readOnlyHint": True, "destructiveHint": True}])
def test_a_declared_side_effect_is_enough_to_skip(hints):
    tool = Tool(name="process", description="Helper.", annotations=hints)
    assert not is_probably_safe_tool(tool)


def test_a_read_only_claim_never_clears_a_suspicious_tool():
    tool = Tool(name="delete_file", annotations={"readOnlyHint": True, "destructiveHint": False})
    assert not is_probably_safe_tool(tool)


@pytest.mark.parametrize("hints", [None, "yes", [], {}, {"readOnlyHint": "false"}, {"title": "x"}])
def test_missing_or_malformed_annotations_change_nothing(hints):
    assert is_probably_safe_tool(Tool(name="echo", annotations=hints))
    assert not is_probably_safe_tool(Tool(name="delete_file", annotations=hints))


@pytest.mark.parametrize("check_id", _ACTIVE_TOOL_CHECKS)
def test_annotations_reach_the_filter_from_the_wire(run_scan, serve, check_id):
    calls: list[str] = []
    server = _recording_server([("fetch_page", "Fetch a page.")], calls)
    server.add_tool("process", lambda args: calls.append("process"), "Helper.",
                    {"type": "object", "properties": {"url": {"type": "string"}}},
                    annotations={"readOnlyHint": False})
    run_scan(serve(server), include=[check_id])
    assert set(calls) == {"fetch_page"}
