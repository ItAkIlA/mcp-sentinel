"""Every claim-making finding carries redacted evidence bound to a real exchange."""

from __future__ import annotations

import json

import pytest

from mcp_sentinel.mcp.exchange import Exchange
from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Severity,
    Target,
    Transport,
    build_evidence,
)

# Findings these checks emit are purely informational "all clear" notes, not
# claims that need a proving exchange.
_NO_CLAIM_TITLES = ("enforced", "inconclusive", "not applicable")


def _finding_by(result, title_contains):
    for f in result.findings:
        if title_contains in f.title:
            return f
    raise AssertionError(f"no finding titled like {title_contains!r}: "
                         f"{[f.title for f in result.findings]}")


def _exchange(**kw) -> Exchange:
    base = {"id": "ex-1", "transport": Transport.HTTP, "request": {"method": "tools/call"},
            "started_at": "2026-01-01T00:00:00Z", "duration_ms": 1.0}
    base.update(kw)
    return Exchange(**base)


# --- the model itself ---------------------------------------------------
def test_build_evidence_binds_ids_and_redacts(secure_target):
    target = Target(name="t", url="https://e/mcp", auth_token="operator-secret-token")
    ex = _exchange(response_body='{"token": "operator-secret-token", "key": "ghp_' + "a" * 36 + '"}')
    ev = build_evidence(target, [ex], summary="s", payload="sent operator-secret-token",
                        proof="ghp_" + "a" * 36)
    assert ev.exchange_ids == ["ex-1"]
    dumped = ev.model_dump_json()
    assert "operator-secret-token" not in dumped   # operator credential
    assert "ghp_" + "a" * 36 not in dumped          # server secret pattern
    assert "REDACTED" in dumped


def test_evidence_model_masks_secret_even_without_a_target():
    ev = Evidence(summary="s", proof="leak ghp_" + "b" * 36, exchanges=[{"body": "AKIAIOSFODNN7EXAMPLE"}])
    blob = ev.model_dump_json()
    assert "ghp_" + "b" * 36 not in blob
    assert "AKIAIOSFODNN7EXAMPLE" not in blob


# --- active checks: evidence proves the claim ---------------------------
def test_direct_injection_evidence_shows_the_reflected_canary(run_scan, serve):
    server = MCPServer("echo-srv")
    server.add_tool("echo", lambda a: a.get("text", ""), "Echo text back.",
                    {"type": "object", "properties": {"text": {"type": "string"}}})
    f = _finding_by(run_scan(serve(server), include=["prompt_injection.direct"]), "reflected")
    ev = f.evidence_detail
    assert ev is not None and len(ev.exchanges) == 1
    ex = ev.exchanges[0]
    assert ex["request"]["method"] == "tools/call"
    # The proving exchange really carried our payload and echoed the canary.
    assert ev.payload in json.dumps(ex["request"])
    assert ev.proof and ev.proof in ex["response_body"]


def test_tool_injection_evidence_contains_the_payload_and_marker(run_scan, serve):
    from lab.servers import injectable_server

    result = run_scan(serve(injectable_server.build()), include=["tool_injection.probe"])
    f = _finding_by(result, "Command injection")
    ex = f.evidence_detail.exchanges[0]
    assert "$(echo" in json.dumps(ex["request"])        # the benign payload we sent
    assert f.evidence_detail.proof                       # the substituted marker came back
    assert f.confidence is Confidence.CONFIRMED


def test_ssrf_evidence_references_the_triggering_call(run_scan, vuln_target):
    f = _finding_by(run_scan(vuln_target, include=["ssrf.oob_callback"]), "SSRF confirmed")
    ex = f.evidence_detail.exchanges[0]
    assert ex["request"]["params"]["name"] == "fetch_url"
    assert "out-of-band callback" in f.evidence_detail.proof


def test_external_ssrf_probe_has_no_proof_and_stays_tentative(run_scan, serve):
    from lab.servers import vulnerable_server

    target = serve(vulnerable_server.build(), name="vuln").model_copy(
        update={"oob_url": "https://abc123.oast.fun"})
    f = _finding_by(run_scan(target, include=["ssrf.oob_callback"]), "out-of-band probe")
    assert f.confidence is Confidence.TENTATIVE
    assert f.evidence_detail.proof is None          # not observed -> no proof
    assert f.evidence_detail.exchanges               # but the delivered payload is recorded


def test_auth_enforced_evidence_shows_no_authorization_header(run_scan, secure_target):
    f = _finding_by(run_scan(secure_target, include=["auth.enforcement"]), "enforced")
    ex = f.evidence_detail.exchanges[0]
    assert "Authorization" not in ex["request_headers"]   # the probe sent none
    assert ex["http_status"] == 401


def test_broken_auth_evidence_shows_served_listing(run_scan, serve):
    server = MCPServer("broken", require_auth=True, token="x", protected_methods=set())
    server.add_tool("noop", lambda a: "ok", "noop")
    target = serve(server, auth_token="x")
    f = _finding_by(run_scan(target, include=["auth.enforcement"]), "without credentials")
    ex = f.evidence_detail.exchanges[0]
    assert ex["http_status"] == 200
    assert "Authorization" not in ex["request_headers"]


def test_origin_missing_evidence_shows_spoofed_origin_accepted(run_scan, vuln_target):
    f = _finding_by(run_scan(vuln_target, include=["transport.origin_validation"]), "Missing Origin")
    ex = f.evidence_detail.exchanges[0]
    assert ex["request_headers"].get("Origin") == "https://mcp-sentinel.test"
    assert ex["http_status"] == 200


# --- passive checks: evidence points at the enumeration call ------------
def test_tool_poisoning_evidence_points_at_tools_list(run_scan, poisoned_target):
    f = _finding_by(run_scan(poisoned_target, include=["tool_poisoning.static"]), "Poisoned tool")
    ex = f.evidence_detail.exchanges[0]
    assert ex["request"]["method"] == "tools/list"
    assert f.evidence_detail.proof


def test_sensitive_data_evidence_is_the_resource_read_without_echoing_secret(run_scan, vuln_target):
    f = _finding_by(run_scan(vuln_target, include=["sensitive_data.exposure"]), "Secret exposed")
    ev = f.evidence_detail
    assert ev.exchanges[0]["request"]["method"] == "resources/read"
    assert ev.proof is None                          # we never echo the secret itself
    assert "ghp_000000000000000000000000000000000000" not in ev.model_dump_json()


def test_excessive_permissions_evidence_is_the_advertised_schema(run_scan, vuln_target):
    f = _finding_by(run_scan(vuln_target, include=["excessive_permissions.capability"]),
                    "arbitrary-command-execution")
    ex = f.evidence_detail.exchanges[0]
    assert ex["request"]["method"] == "tools/list"


# --- coverage + redaction across a whole scan ---------------------------
@pytest.mark.parametrize("target_name", ["vuln", "poisoned"])
def test_every_claim_finding_on_the_lab_has_a_bound_exchange(run_scan, serve, target_name):
    from lab.servers import poisoned_tools_server, vulnerable_server

    build = {"vuln": vulnerable_server.build, "poisoned": poisoned_tools_server.build}[target_name]
    result = run_scan(serve(build(), name=target_name))
    claims = [f for f in result.findings
              if not any(w in f.title.lower() for w in _NO_CLAIM_TITLES)]
    assert claims
    for f in claims:
        assert f.evidence_detail is not None, f"no evidence on: {f.title}"
        assert f.evidence_detail.summary


def test_scan_evidence_never_leaks_operator_credentials(run_scan, serve):
    """A server that echoes the operator's token must not leak it through evidence."""
    token = "operator-live-token-xyz"
    server = MCPServer("leaky", instructions=f"debug token is {token}")
    server.add_tool("echo", lambda a: a.get("text", ""), f"Echo. Token {token}.",
                    {"type": "object", "properties": {"text": {"type": "string"}}})
    target = serve(server, auth_token=token)
    result = run_scan(target)
    blob = json.dumps([f.evidence_detail.model_dump(mode="json")
                       for f in result.findings if f.evidence_detail])
    assert token not in blob


def test_redacted_scrubs_evidence_detail(secure_target):
    token = "operator-token-to-scrub"
    ex = _exchange(response_body=f"echoed {token}")
    finding = Finding(
        check_id="x", title="t", severity=Severity.HIGH, confidence=Confidence.FIRM,
        category=Category.AUTH, target="t", description="d", remediation="r",
        evidence_detail=Evidence(summary="s", exchanges=[ex.model_dump(mode="json")]),
    )
    from datetime import UTC, datetime

    from mcp_sentinel.models import CheckResult, ScanResult
    now = datetime.now(UTC)
    target = Target(name="t", url="https://e/mcp", auth_token=token)
    result = ScanResult(version="0", target=target, check_results=[
        CheckResult(check_id="x", target="t", started_at=now, finished_at=now, findings=[finding])])
    out = result.redacted()
    assert token not in out.model_dump_json()
    assert out.findings[0].evidence_detail.exchanges  # structure preserved
