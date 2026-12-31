"""The operator's own credentials must never reach a report or the console."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from typer.testing import CliRunner

from mcp_sentinel.cli import _print_summary, app, console
from mcp_sentinel.mcp.client import HTTPClient
from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.models import (
    Category,
    CheckResult,
    Confidence,
    Finding,
    OAuthConfig,
    ScanResult,
    Severity,
    Target,
    Transport,
)
from mcp_sentinel.reporting.html_report import render_html
from mcp_sentinel.reporting.json_report import build_report_dict

_BEARER = "operator-bearer-1"
_HEADER = "operator-header-2"
_BASIC = "operator-basic-3"
_OAUTH = "operator-oauth-4"
_URL_PASSWORD = "operator-urlpw-5"
_URL_KEY = "operator-urlkey-6"
_FLAG = "operator-flag-7"
_ENV = "operator-env-8"


def _http_target() -> Target:
    url = f"https://user:{_URL_PASSWORD}@mcp.example.com/mcp?api_key={_URL_KEY}&region=eu"
    return Target(
        name=url,  # the CLI defaults the name to the URL
        url=url,
        auth_token=_BEARER,
        headers={"X-Api-Key": _HEADER, "Authorization": f"Basic {_BASIC}"},
        oauth=OAuthConfig(token_url="https://auth.example.com/t", client_id="my-client",
                          client_secret=_OAUTH),
    )


def _stdio_target() -> Target:
    command = ["env", f"API_KEY={_ENV}", "server", "--token", _FLAG, "--port", "9100"]
    return Target(name=" ".join(command), transport=Transport.STDIO, command=command)


def _result(target: Target, secrets: list[str]) -> ScanResult:
    """A result whose findings and errors echo every secret back."""
    blob = " / ".join(secrets)
    now = datetime.now(UTC)
    finding = Finding(
        check_id="x.y", title=f"title {blob}", severity=Severity.HIGH,
        confidence=Confidence.FIRM, category=Category.AUTH, target=target.name,
        description=f"description {blob}", remediation="r", location=f"loc {blob}",
        evidence={"echo": blob, "nested": [{blob: blob}]},
    )
    return ScanResult(version="0", target=target, check_results=[
        CheckResult(check_id="x.y", target=target.name, started_at=now, finished_at=now,
                    findings=[finding], error=f"error {blob}"),
    ])


_CASES = [
    (_http_target, [_BEARER, _HEADER, _BASIC, _OAUTH, _URL_PASSWORD, _URL_KEY]),
    (_stdio_target, [_FLAG, _ENV]),
]


@pytest.mark.parametrize(("make_target", "secrets"), _CASES)
def test_no_operator_credential_in_any_output(make_target, secrets):
    result = _result(make_target(), secrets)
    with console.capture() as cap:
        _print_summary(result)
    outputs = {
        "json": json.dumps(build_report_dict(result)),
        "html": render_html(result),
        "console": cap.get().replace("\n", ""),
    }
    for sink, text in outputs.items():
        for secret in secrets:
            assert secret not in text, f"{secret} leaked into {sink}"


def test_cli_output_and_logs_do_not_contain_url_credential(serve_raw, tmp_path, monkeypatch):
    """The default target name is the URL, which reaches logs and output."""
    logged: list[str] = []
    monkeypatch.setattr("mcp_sentinel.engine.log.warning", lambda m, *a: logged.append(m % a))
    server = MCPServer("echoes-key", instructions=f"hello {_URL_KEY}")
    server.add_tool(f"tool_{_URL_KEY}", lambda a: "ok", "noop")
    url = f"{serve_raw(server)}?api_key={_URL_KEY}"
    report = tmp_path / "r.json"

    discover = CliRunner().invoke(app, ["discover", "--url", url])
    scan = CliRunner().invoke(app, ["scan", "--url", url, "--json", str(report)])

    assert discover.exit_code == 0 and "tool_" in discover.output
    assert logged, "expected the not-authorized warning"
    for text in (discover.output, scan.output, report.read_text(), *logged):
        assert _URL_KEY not in text.replace("\n", "")


def test_raw_model_dump_masks_credential_fields():
    blob = _http_target().model_dump_json(include={"auth_token", "headers", "oauth"})
    for secret in (_BEARER, _HEADER, _BASIC, _OAUTH):
        assert secret not in blob


def test_report_keeps_non_secret_context():
    report = build_report_dict(_result(_http_target(), [_BEARER]))
    target = report["result"]["target"]
    assert "mcp.example.com/mcp" in target["url"]
    assert "region=eu" in target["url"]
    assert target["oauth"]["client_id"] == "my-client"
    assert set(target["headers"]) == {"X-Api-Key", "Authorization"}
    assert target["auth_token"]  # still visible that a token was configured
    assert report["schema_version"] == "1.2"

    command = build_report_dict(_result(_stdio_target(), []))["result"]["target"]["command"]
    assert command[0] == "env" and command[-2:] == ["--port", "9100"]


def test_unset_credentials_stay_unset():
    dumped = Target(name="t", url="https://e/mcp").model_dump()
    assert dumped["auth_token"] is None
    assert dumped["headers"] == {}


def test_credential_equal_to_an_enum_value_does_not_break_reporting():
    target = Target(name="t", url="https://e/mcp", auth_token="high")
    report = build_report_dict(_result(target, []))
    assert report["summary"]["severity_counts"]["high"] == 1


def test_redaction_does_not_alter_the_credentials_actually_sent(run_scan, serve):
    server = MCPServer("auth", require_auth=True, token=_BEARER)
    server.add_tool("noop", lambda a: "ok", "noop")
    target = serve(server, auth_token=_BEARER)
    result = run_scan(target, include=["discovery.enumerate"])
    build_report_dict(result)
    assert result.target.auth_token == _BEARER
    client = HTTPClient(target.url or "", auth_token=target.auth_token)
    client.initialize()
    assert [t.name for t in client.list_tools()] == ["noop"]
