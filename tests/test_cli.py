from lab.servers import vulnerable_server
from typer.testing import CliRunner

from mcp_sentinel.cli import app

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "mcp-sentinel" in result.stdout


def test_list_checks():
    # Widen the virtual terminal so the Rich table does not wrap check ids.
    result = runner.invoke(app, ["list-checks"], env={"COLUMNS": "200"})
    assert result.exit_code == 0
    assert "ssrf.oob_callback" in result.stdout
    assert "tool_poisoning.static" in result.stdout


def test_scan_exit_code_and_reports(serve_raw, tmp_path):
    url = serve_raw(vulnerable_server.build())
    jout = tmp_path / "r.json"
    result = runner.invoke(
        app,
        ["scan", "--url", url, "--authorized", "--json", str(jout), "--fail-on", "high"],
    )
    # High/critical findings present -> CI gating exit code 2.
    assert result.exit_code == 2
    assert jout.exists()


def test_scan_passive_on_unauthorized(serve_raw, tmp_path):
    url = serve_raw(vulnerable_server.build())
    # No --authorized: active checks skipped; still reports passive findings.
    result = runner.invoke(app, ["scan", "--url", url, "--fail-on", "critical"])
    # Passive secret finding is critical -> exit 2 at fail-on critical.
    assert result.exit_code == 2


def test_discover(serve_raw):
    url = serve_raw(vulnerable_server.build())
    result = runner.invoke(app, ["discover", "--url", url])
    assert result.exit_code == 0
    assert "fetch_url" in result.stdout
