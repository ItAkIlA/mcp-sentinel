"""Reports render the bound evidence (HTML proof blocks + JSON schema 1.1)."""

from __future__ import annotations

from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.reporting import write_html_report
from mcp_sentinel.reporting.json_report import build_report_dict


def _all_findings(report: dict) -> list[dict]:
    return [f for cr in report["result"]["check_results"] for f in cr["findings"]]


# --- JSON ---------------------------------------------------------------
def test_json_schema_is_bumped_and_carries_evidence(run_scan, vuln_target):
    report = build_report_dict(run_scan(vuln_target))
    assert report["schema_version"] == "1.2"
    ssrf = next(f for f in _all_findings(report) if "SSRF confirmed" in f["title"])
    ed = ssrf["evidence_detail"]
    assert ed is not None
    assert ed["exchange_ids"]
    assert ed["exchanges"][0]["request"]["params"]["name"] == "fetch_url"
    assert "out-of-band callback" in ed["proof"]


def test_json_evidence_is_redacted(run_scan, serve):
    token = "operator-token-json-xyz"
    server = MCPServer("leaky", instructions=f"debug token {token}")
    server.add_tool("echo", lambda a: a.get("text", ""), "Echo.",
                    {"type": "object", "properties": {"text": {"type": "string"}}})
    import json

    report = build_report_dict(run_scan(serve(server, auth_token=token)))
    assert token not in json.dumps(report)


# --- HTML ---------------------------------------------------------------
def test_html_has_a_collapsible_proof_block_with_request_and_response(run_scan, vuln_target, tmp_path):
    html = write_html_report(run_scan(vuln_target), tmp_path / "r.html").read_text()
    assert '<details class="proof">' in html      # collapsible
    assert "Proof" in html
    assert "tools/call" in html                    # the proving request
    assert "out-of-band callback" in html          # the proof text


def test_html_shows_the_injected_payload_for_tool_injection(run_scan, serve, tmp_path):
    from lab.servers import injectable_server

    result = run_scan(serve(injectable_server.build()), include=["tool_injection.probe"])
    html = write_html_report(result, tmp_path / "r.html").read_text()
    assert "Command injection" in html
    assert "$(echo" in html                        # the benign payload, shown in the request


def test_html_hides_operator_and_server_secrets(run_scan, serve, tmp_path):
    token = "operator-token-html-xyz"
    server = MCPServer("leaky", instructions=f"token {token}")
    server.add_tool("echo", lambda a: a.get("text", ""), "Echo.",
                    {"type": "object", "properties": {"text": {"type": "string"}}})
    html = write_html_report(run_scan(serve(server, auth_token=token)), tmp_path / "r.html").read_text()
    assert token not in html


def test_html_stays_self_contained(run_scan, vuln_target, tmp_path):
    html = write_html_report(run_scan(vuln_target), tmp_path / "r.html").read_text()
    assert "script src" not in html.lower()
    assert "http-equiv" not in html.lower()
    assert "https://img.shields.io" not in html


def test_html_renders_when_a_finding_has_no_evidence(tmp_path):
    from datetime import UTC, datetime

    from mcp_sentinel.models import (
        Category,
        CheckResult,
        Confidence,
        Finding,
        ScanResult,
        Severity,
        Target,
    )
    now = datetime.now(UTC)
    finding = Finding(check_id="x", title="bare", severity=Severity.LOW,
                      confidence=Confidence.FIRM, category=Category.DISCOVERY, target="t",
                      description="d", remediation="r")  # no evidence_detail
    result = ScanResult(version="0", target=Target(name="t", url="https://e/mcp"),
                        check_results=[CheckResult(check_id="x", target="t", started_at=now,
                                                   finished_at=now, findings=[finding])])
    html = write_html_report(result, tmp_path / "r.html").read_text()
    assert "bare" in html
