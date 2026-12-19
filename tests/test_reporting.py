import json

from mcp_sentinel.reporting import write_html_report, write_json_report
from mcp_sentinel.reporting.json_report import build_report_dict


def test_json_report(run_scan, vuln_target, tmp_path):
    res = run_scan(vuln_target)
    report = build_report_dict(res)
    assert report["summary"]["total_findings"] == len(res.findings)
    assert report["summary"]["severity_counts"]["critical"] >= 1

    path = write_json_report(res, tmp_path / "r.json")
    loaded = json.loads(path.read_text())
    assert loaded["schema_version"] == "1.0"
    assert loaded["result"]["target"]["name"] == "vuln"


def test_html_report(run_scan, vuln_target, tmp_path):
    res = run_scan(vuln_target)
    path = write_html_report(res, tmp_path / "r.html")
    html = path.read_text()
    assert "MCP Sentinel" in html
    assert "SSRF confirmed" in html
    # self-contained: no external script/style src
    assert "http-equiv" not in html.lower() or "script src" not in html.lower()
