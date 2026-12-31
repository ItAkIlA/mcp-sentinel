"""Additional CLI coverage: stdio targets, report flags, selection, error paths."""

from __future__ import annotations

import sys
import textwrap

from lab.servers import vulnerable_server
from typer.testing import CliRunner

from mcp_sentinel.cli import app

runner = CliRunner()

STDIO_SERVER = textwrap.dedent(
    """
    import json, sys
    def send(o): sys.stdout.write(json.dumps(o)+"\\n"); sys.stdout.flush()
    for line in sys.stdin:
        line=line.strip()
        if not line: continue
        m=json.loads(line); mid=m.get("id"); meth=m.get("method")
        if meth=="initialize":
            send({"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2025-06-18",
                 "capabilities":{},"serverInfo":{"name":"cli-stdio","version":"1"}}})
        elif meth in ("tools/list","resources/list","prompts/list"):
            key=meth.split("/")[0]
            send({"jsonrpc":"2.0","id":mid,"result":{key:[]}})
        elif meth and meth.startswith("notifications/"):
            pass
        else:
            send({"jsonrpc":"2.0","id":mid,"result":{}})
    """
)


def test_scan_requires_a_target():
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 1
    assert "target is required" in result.stdout


def test_scan_rejects_url_and_stdio_together():
    result = runner.invoke(app, ["scan", "--url", "http://x/mcp", "--stdio", "python s.py"])
    assert result.exit_code == 1
    assert "not both" in result.stdout


def test_scan_stdio_target(tmp_path):
    p = tmp_path / "s.py"
    p.write_text(STDIO_SERVER)
    result = runner.invoke(
        app,
        ["scan", "--stdio", f"{sys.executable} {p}", "--passive", "--fail-on", "critical"],
    )
    # Empty server -> no findings -> exit 0.
    assert result.exit_code == 0
    assert "Findings for" in result.stdout


def test_scan_html_and_passive_and_exclude(serve_raw, tmp_path):
    url = serve_raw(vulnerable_server.build())
    html = tmp_path / "r.html"
    result = runner.invoke(
        app,
        ["scan", "--url", url, "--authorized", "--passive",
         "--exclude", "discovery.enumerate", "--html", str(html), "--fail-on", "critical"],
    )
    # Passive still finds the critical secret -> exit 2.
    assert result.exit_code == 2
    assert html.exists()
    assert "HTML report" in result.stdout
    # discovery excluded.
    assert "MCP server enumerated" not in result.stdout


def test_scan_include_category(serve_raw):
    url = serve_raw(vulnerable_server.build())
    result = runner.invoke(
        app, ["scan", "--url", url, "--authorized", "--allow-active-tool", "fetch_url",
              "--include", "ssrf", "--fail-on", "high"]
    )
    assert result.exit_code == 2
    assert "SSRF confirmed" in result.stdout


def test_lab_unknown_server():
    result = runner.invoke(app, ["lab", "bogus"])
    assert result.exit_code == 1
    assert "unknown lab server" in result.stdout


def test_config_multitarget_scan(serve_raw, tmp_path):
    url = serve_raw(vulnerable_server.build())
    cfg = tmp_path / "targets.json"
    cfg.write_text(
        f'[{{"name":"t1","transport":"http","url":"{url}","authorized":true}}]'
    )
    result = runner.invoke(app, ["scan", "--config", str(cfg), "--fail-on", "critical"])
    assert result.exit_code == 2
    assert "Findings for" in result.stdout
