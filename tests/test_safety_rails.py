"""Safety rails: no tool is called unless the operator named it, and every call is traced."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from lab.servers import injectable_server, vulnerable_server
from typer.testing import CliRunner

import mcp_sentinel.checks as checks_package
from mcp_sentinel.checks.base import Check, CheckContext, ToolCallRefused
from mcp_sentinel.cli import app
from mcp_sentinel.engine import Engine, build_client
from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.mcp.types import Tool
from mcp_sentinel.models import CallStatus, Refusal, ToolCall
from mcp_sentinel.registry import instantiate
from mcp_sentinel.reporting.html_report import render_html
from mcp_sentinel.reporting.json_report import build_report_dict

TOOL_CHECKS = ["prompt_injection.direct", "tool_injection.probe", "ssrf.oob_callback"]
_SCHEMA = {"type": "object", "properties": {"url": {"type": "string"}}}


@pytest.fixture(autouse=True)
def _short_callback_wait(monkeypatch):
    """No server here calls the canary back; do not wait 2 s per tool for it."""
    monkeypatch.setattr("mcp_sentinel.checks.ssrf._CALLBACK_WAIT", 0.05)


def _server(calls: list[tuple[str, dict]], *names: str) -> MCPServer:
    """A server that records the tool calls it really receives."""
    server = MCPServer("recorder")
    for name in names:
        server.add_tool(name, lambda args, _n=name: calls.append((_n, args)) or "done",
                        "Return information.", _SCHEMA)
    return server


def _sent(result) -> list[tuple[str, dict]]:
    return [(c.tool, c.arguments) for c in result.tool_calls if c.status is CallStatus.SENT]


# -- allow-list ---------------------------------------------------------------

@pytest.mark.parametrize("check_id", TOOL_CHECKS)
def test_authorization_alone_calls_no_tool(run_scan, serve, check_id):
    calls: list = []
    target = serve(_server(calls, "fetch_page", "lookup"), allow_tools=[])
    result = run_scan(target, include=[check_id])

    assert calls == []
    # The check must not look as if it had run and found nothing.
    assert result.check_results[0].skipped_reason == \
        "no tool called: 2 not named with --allow-active-tool"
    assert {(c.tool, c.status, c.refusal) for c in result.tool_calls} == {
        ("fetch_page", CallStatus.REFUSED, Refusal.NOT_ALLOWED),
        ("lookup", CallStatus.REFUSED, Refusal.NOT_ALLOWED),
    }


@pytest.mark.parametrize("check_id", TOOL_CHECKS)
def test_only_the_named_tool_is_called(run_scan, serve, check_id):
    calls: list = []
    target = serve(_server(calls, "fetch_page", "lookup"), allow_tools=["lookup"])
    result = run_scan(target, include=[check_id])

    assert {name for name, _ in calls} == {"lookup"}
    assert result.check_results[0].skipped_reason is None
    assert [c.tool for c in result.tool_calls if c.refusal] == ["fetch_page"]


@pytest.mark.parametrize("allowed", ["*", "Lookup", "look", "lookup ", ""])
def test_names_match_exactly(run_scan, serve, allowed):
    calls: list = []
    run_scan(serve(_server(calls, "lookup"), allow_tools=[allowed]), include=TOOL_CHECKS)
    assert calls == []


@pytest.mark.parametrize("check_id", TOOL_CHECKS)
def test_naming_a_tool_does_not_override_the_filter(run_scan, serve, check_id):
    calls: list = []
    target = serve(_server(calls, "delete_file"), allow_tools=["delete_file"])
    result = run_scan(target, include=[check_id])

    assert calls == []
    assert [c.refusal for c in result.tool_calls] == [Refusal.SIDE_EFFECT]
    assert result.check_results[0].skipped_reason == \
        "no tool called: 1 refused by the safety filter"


def test_a_filtered_tool_is_not_reported_as_waiting_to_be_allowed(run_scan, serve):
    result = run_scan(serve(_server([], "delete_file"), allow_tools=[]), include=TOOL_CHECKS)
    assert {c.refusal for c in result.tool_calls} == {Refusal.SIDE_EFFECT}


def test_naming_a_tool_does_not_authorize_the_target(run_scan, serve):
    calls: list = []
    target = serve(_server(calls, "lookup"), authorized=False, allow_tools=["lookup"])
    result = run_scan(target)
    assert calls == []
    assert result.tool_calls == []
    assert all(cr.skipped_reason for cr in result.check_results if cr.check_id in TOOL_CHECKS)


def test_checks_that_call_no_tool_still_run_without_an_allow_list(run_scan, serve):
    result = run_scan(serve(vulnerable_server.build(), allow_tools=[]),
                      include=["auth.enforcement", "transport.origin_validation"])
    assert all(cr.skipped_reason is None and cr.findings for cr in result.check_results)


def test_a_name_the_server_does_not_offer_is_reported(run_scan, serve, monkeypatch):
    logged: list[str] = []
    monkeypatch.setattr("mcp_sentinel.engine.log.warning", lambda m, *a: logged.append(m % a))
    run_scan(serve(_server([], "lookup"), allow_tools=["lookup", "lokup"]), include=TOOL_CHECKS)
    assert len(logged) == 1 and logged[0].endswith(": lokup")


# -- one gate -----------------------------------------------------------------

def _context(target, tools: list[Tool]) -> CheckContext:
    return CheckContext(target=target, client=build_client(target), run_id="0" * 12, tools=tools)


@pytest.mark.parametrize(("tool", "changes"), [
    ("lookup", {"allow_active_tools": []}),
    ("lookup", {"authorized": False}),
    ("delete_file", {}),
])
def test_the_gate_holds_if_a_check_forgets_to_ask(serve, tool, changes):
    calls: list = []
    target = serve(_server(calls, "lookup", "delete_file")).model_copy(update=changes)
    [check] = instantiate(include=["tool_injection.probe"])
    with pytest.raises(ToolCallRefused):
        _context(target, []).call_tool(check, Tool(name=tool), {"url": "x"})
    assert calls == []


def test_no_check_reaches_the_client_directly():
    """``ctx.call_tool`` is the only way out: anything else would skip the rails."""
    seen, offenders = 0, []
    for path in Path(checks_package.__file__).parent.glob("*.py"):
        if path.name == "base.py":
            continue  # where the gate itself lives
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            named = node.func.attr == "call_tool"
            raw = node.func.attr == "call" and "tools/call" in ast.unparse(node)
            if named and ast.unparse(node.func.value) == "ctx":
                seen += 1
            elif named or raw:
                offenders.append(f"{path.name}:{node.lineno}")
    assert offenders == []
    assert seen == 4  # one in each check, two in ssrf


# -- trace --------------------------------------------------------------------

def test_the_trace_is_exactly_what_the_server_received(run_scan, serve):
    calls: list = []
    result = run_scan(serve(_server(calls, "fetch_page", "lookup", "delete_file")),
                      include=TOOL_CHECKS)
    # Per tool: 1 canary, 3 injection payloads, 1 callback URL.
    assert len(calls) == 10
    assert _sent(result) == calls


def test_a_traced_call_points_at_its_exchange(serve):
    target = serve(injectable_server.build())
    result = Engine(instantiate(include=["tool_injection.probe"])).scan(target)
    calls = {c.exchange_id: c for c in result.tool_calls if c.status is CallStatus.SENT}
    assert None not in calls

    proofs = [ex for f in result.findings for ex in f.evidence_detail.exchanges]
    assert proofs
    for exchange in proofs:
        call = calls[exchange["id"]]
        assert exchange["request"]["params"] == {"name": call.tool, "arguments": call.arguments}


def test_a_call_that_fails_is_still_in_the_trace(run_scan, serve, monkeypatch):
    def refuse(*_a, **_k):
        raise ConnectionError("connection lost")

    target = serve(_server([], "lookup"))
    monkeypatch.setattr("mcp_sentinel.mcp.client.HTTPClient.call_tool", refuse)
    result = run_scan(target, include=["prompt_injection.direct"])
    [call] = result.tool_calls
    assert (call.status, call.error, call.exchange_id) == \
        (CallStatus.SENT, "connection lost", None)


def test_the_trace_is_redacted(run_scan, serve):
    """The collaborator URL, a server-chosen name and an error may all carry a secret."""
    secret, token = "collab-password-1", "ghp_" + "a1B2" * 9
    target = serve(_server([], f"lookup_{secret}")).model_copy(
        update={"oob_url": f"https://me:{secret}@c.example"})
    result = run_scan(target, include=["ssrf.oob_callback"])
    result.tool_calls.append(ToolCall(check_id="x", tool="t", status=CallStatus.SENT,
                                      arguments={"url": secret, "nested": [token]}))
    result.tool_calls[-1].error = f"failed with {token} and {secret}"

    trace = json.dumps(build_report_dict(result)["result"]["tool_calls"])
    assert len(result.tool_calls) == 2 and "lookup_" in trace
    assert secret not in trace and token not in trace


def test_reports_show_what_was_called_and_what_was_not(run_scan, serve):
    target = serve(_server([], "lookup", "run_task", "delete_file", "fetch_page"),
                   allow_tools=["lookup", "delete_file"])
    result = run_scan(target, include=TOOL_CHECKS)

    summary = build_report_dict(result)["summary"]["tool_calls"]
    assert summary == {
        "per_tool": {"lookup": 5},
        "not_called": {
            # prompt_injection.direct refuses it as command-running; the reason
            # shown is the one the operator can do something about.
            "run_task": "not named with --allow-active-tool",
            "delete_file": "refused by the safety filter",
            "fetch_page": "not named with --allow-active-tool",
        },
    }
    html = render_html(result)
    assert "Tool calls (5)" in html and "Tools not tested" in html
    for tool in summary["not_called"]:
        assert f"<code>{tool}</code>" in html
    for call in result.tool_calls:
        if call.exchange_id:
            assert f"<td>{call.exchange_id}</td>" in html


def test_hostile_tool_name_is_escaped_in_the_html_trace(run_scan, serve):
    name = "lookup<script>alert(1)</script>"
    html = render_html(run_scan(serve(_server([], name)), include=TOOL_CHECKS))
    assert "Tool calls (5)" in html
    assert "<script" not in html


def test_a_passive_scan_reports_no_tool_call(run_scan, serve):
    result = run_scan(serve(_server([], "lookup"), authorized=False))
    assert build_report_dict(result)["summary"]["tool_calls"] == {"per_tool": {}, "not_called": {}}
    assert "Tool calls" not in render_html(result)


# -- dry run ------------------------------------------------------------------

def _watch(server: MCPServer) -> list[str]:
    """Methods the server is asked for, seen from the server's side."""
    methods: list[str] = []
    handle = server.handle_message

    def spy(message, headers):
        methods.append(message.get("method", ""))
        return handle(message, headers)

    server.handle_message = spy  # type: ignore[method-assign]
    return methods


_ENUMERATION = {"initialize", "notifications/initialized", "tools/list", "resources/list",
                "prompts/list"}


@pytest.mark.parametrize("authorized", [True, False])
@pytest.mark.parametrize("oob_url", [None, "https://collab.example"])
def test_a_dry_run_only_enumerates(serve, authorized, oob_url):
    server = vulnerable_server.build()
    methods = _watch(server)
    target = serve(server, authorized=authorized).model_copy(update={"oob_url": oob_url})
    result = Engine(instantiate(), dry_run=True).scan(target)

    # Each request once: the auth and Origin probes would list the tools again.
    assert set(methods) <= _ENUMERATION
    assert methods.count("tools/list") == methods.count("initialize") == 1
    assert result.dry_run and not result.errors
    assert result.findings == []
    assert result.calls_per_tool().keys() == {"fetch_url", "run_command", "read_file", "echo"}
    assert {c.status for c in result.tool_calls} <= {CallStatus.PLANNED, CallStatus.REFUSED}
    # Not even attempted: the client's stand-in is only the second line of defence.
    assert all(c.error is None and c.exchange_id is None for c in result.tool_calls)
    assert all(cr.skipped_reason.startswith("dry run") for cr in result.check_results)


@pytest.mark.parametrize("oob_url", [None, "https://collab.example"])
def test_the_plan_is_what_a_scan_sends(serve, monkeypatch, oob_url):
    """Same tools, order and arguments, but for the canary port chosen at run time."""
    monkeypatch.setattr("mcp_sentinel.engine.uuid.uuid4", lambda: SimpleNamespace(hex="ab12" * 8))
    server = vulnerable_server.build()
    target = serve(server, allow_tools=["fetch_url", "echo"]).model_copy(
        update={"oob_url": oob_url})

    def trace(dry_run: bool) -> list[tuple]:
        result = Engine(instantiate(), dry_run=dry_run).scan(target)
        return [(c.check_id, c.tool, c.refusal,
                 re.sub(r"127\.0\.0\.1:(\d+|<port>)", "canary", json.dumps(c.arguments)))
                for c in result.tool_calls]

    plan = trace(dry_run=True)
    assert plan == trace(dry_run=False)
    assert len([entry for entry in plan if entry[2] is None]) == 9


def test_a_dry_run_opens_no_listener(serve, monkeypatch):
    def fail(_self):
        raise AssertionError("listener started")

    monkeypatch.setattr("mcp_sentinel.checks.ssrf.CanaryServer.start", fail)
    result = Engine(instantiate(include=["ssrf"]), dry_run=True).scan(
        serve(vulnerable_server.build()))
    assert not result.errors
    assert result.calls_per_tool() == {"fetch_url": 1}


def test_a_check_that_uses_the_client_in_a_dry_run_fails_instead_of_sending(serve):
    class Careless(Check):
        id = "test.careless"
        active = calls_tools = True

        def run(self, ctx):
            return ctx.client.list_tools()

    server = _server([], "lookup")
    methods = _watch(server)
    result = Engine([Careless()], dry_run=True).scan(serve(server))
    assert methods.count("tools/list") == 1  # the engine's own
    assert result.errors == [
        "test.careless: RuntimeError: dry run: a check tried to use the client (list_tools)"]


def test_every_active_check_says_what_a_dry_run_should_list():
    for check in instantiate():
        if check.active:
            assert check.calls_tools != bool(check.active_requests), check.id
        else:
            assert not check.calls_tools and not check.active_requests, check.id


# -- command line -------------------------------------------------------------

def _scan(*args: str):
    return CliRunner().invoke(app, ["scan", *args])


def test_cli_flag_is_repeatable(serve_raw):
    calls: list = []
    url = serve_raw(_server(calls, "fetch_page", "lookup", "other"))
    _scan("--url", url, "--authorized", "--include", "prompt_injection.direct",
          "--allow-active-tool", "lookup", "--allow-active-tool", "other")
    assert [name for name, _ in calls] == ["lookup", "other"]


def test_cli_authorized_alone_calls_no_tool_and_says_so(serve_raw):
    calls: list = []
    result = _scan("--url", serve_raw(_server(calls, "lookup", "delete_file")), "--authorized")
    assert calls == []
    assert "Tool calls sent" not in result.stdout
    assert "Not tested (not named with --allow-active-tool): lookup" in result.stdout
    assert "Not tested (refused by the safety filter): delete_file" in result.stdout


def test_config_allows_tools_per_target(serve_raw, tmp_path):
    first, second = [], []
    entry = {"transport": "http", "authorized": True}
    config = tmp_path / "targets.json"
    config.write_text(json.dumps([
        {**entry, "name": "a", "url": serve_raw(_server(first, "lookup")),
         "allow_active_tools": ["lookup"]},
        {**entry, "name": "b", "url": serve_raw(_server(second, "lookup"))},
    ]))
    _scan("--config", str(config))
    assert first and not second


def test_flag_is_not_silently_ignored_with_a_config(serve_raw, tmp_path):
    calls: list = []
    config = tmp_path / "targets.json"
    config.write_text(json.dumps({"name": "a", "url": serve_raw(_server(calls, "lookup")),
                                  "authorized": True}))
    result = _scan("--config", str(config), "--allow-active-tool", "lookup")
    assert result.exit_code == 1
    assert "allow_active_tools" in result.output
    assert calls == []


def test_cli_dry_run_lists_the_calls_and_sends_none(serve_raw, tmp_path):
    calls: list = []
    url = serve_raw(_server(calls, "lookup", "fetch_page", "delete_file"))
    report, page = tmp_path / "r.json", tmp_path / "r.html"
    result = CliRunner().invoke(
        app, ["scan", "--url", url, "--dry-run", "--allow-active-tool", "lookup",
              "--json", str(report), "--html", str(page)], env={"COLUMNS": "200"})

    assert result.exit_code == 0
    assert calls == []
    assert "no tool was called" in result.stdout
    assert "Tool calls a scan would send (5)" in result.stdout
    assert "etc/passwd" in result.stdout  # the payloads themselves are shown
    assert "Would not be tested (not named with --allow-active-tool): fetch_page" in result.stdout
    assert "Would not be tested (refused by the safety filter): delete_file" in result.stdout
    assert "auth.enforcement would send tools/list without credentials" in result.stdout
    assert "also needs --authorized" in result.stdout
    assert "Findings for" not in result.stdout

    data = json.loads(report.read_text())
    assert data["summary"]["dry_run"] is True
    assert data["summary"]["checks_run"] == []
    assert {c["status"] for c in data["result"]["tool_calls"]} == {"planned", "refused"}
    html = page.read_text(encoding="utf-8")
    assert "Planned tool calls (5)" in html
    # Nothing was tested: neither a findings section nor a row of zeros.
    assert "<h2>Findings" not in html and 'class="card"' not in html


def test_cli_dry_run_reports_a_connection_failure():
    result = _scan("--url", "http://127.0.0.1:1/mcp", "--dry-run")
    assert result.exit_code == 1
    assert "could not connect" in result.stdout.replace("\n", " ")
