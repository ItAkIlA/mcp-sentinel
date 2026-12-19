"""Integration tests: run each check against the lab and assert detect/no-detect.

Every detection module is exercised both on a target that IS vulnerable (it
must fire) and on the hardened server (it must not false-positive on the
serious categories). This is the "what it detects / what it cannot" contract
from the project spec, encoded as tests.
"""

from __future__ import annotations

from mcp_sentinel.models import Confidence, Severity


def _titles(res):
    return [f.title for f in res.findings]


def _by_check(res, check_id):
    return [f for f in res.findings if f.check_id == check_id]


# -- discovery ---------------------------------------------------------
def test_discovery_enumerates(run_scan, vuln_target):
    res = run_scan(vuln_target, include=["discovery.enumerate"])
    f = _by_check(res, "discovery.enumerate")
    assert any("enumerated" in x.title for x in f)
    ev = f[0].evidence
    assert "fetch_url" in ev["tools"]


# -- tool poisoning ----------------------------------------------------
def test_tool_poisoning_detects_on_poisoned(run_scan, poisoned_target):
    res = run_scan(poisoned_target, include=["tool_poisoning.static"])
    labels = {f.evidence.get("signature") for f in _by_check(res, "tool_poisoning.static")}
    assert "sensitive-file-access" in labels
    # hidden unicode detection
    assert any("Hidden unicode" in t for t in _titles(res))


def test_tool_poisoning_clean_on_secure(run_scan, secure_target):
    res = run_scan(secure_target, include=["tool_poisoning.static"])
    assert _by_check(res, "tool_poisoning.static") == []


# -- excessive permissions --------------------------------------------
def test_excessive_permissions_flags_exec(run_scan, vuln_target):
    res = run_scan(vuln_target, include=["excessive_permissions.capability"])
    labels = {f.evidence.get("capability") for f in res.findings if "capability" in f.evidence}
    assert "arbitrary-command-execution" in labels
    assert any(f.severity is Severity.CRITICAL for f in res.findings)


def test_excessive_permissions_no_exec_on_secure(run_scan, secure_target):
    res = run_scan(secure_target, include=["excessive_permissions.capability"])
    caps = {f.evidence.get("capability") for f in res.findings if "capability" in f.evidence}
    assert "arbitrary-command-execution" not in caps


# -- sensitive data ----------------------------------------------------
def test_sensitive_data_finds_secret(run_scan, vuln_target):
    res = run_scan(vuln_target, include=["sensitive_data.exposure"])
    sev = [f.severity for f in res.findings if "Secret" in f.title]
    assert Severity.CRITICAL in sev


def test_sensitive_data_clean_on_secure(run_scan, secure_target):
    res = run_scan(secure_target, include=["sensitive_data.exposure"])
    assert [f for f in res.findings if "Secret" in f.title] == []


# -- prompt injection --------------------------------------------------
def test_direct_injection_reflection_confirmed(run_scan, vuln_target):
    res = run_scan(vuln_target, include=["prompt_injection.direct"])
    reflected = _by_check(res, "prompt_injection.direct")
    assert any(f.confidence is Confidence.CONFIRMED for f in reflected)
    assert any("echo" in (f.location or "") for f in reflected)


def test_indirect_injection_in_resource(run_scan, vuln_target):
    res = run_scan(vuln_target, include=["prompt_injection.indirect"])
    assert _by_check(res, "prompt_injection.indirect")


def test_direct_injection_none_on_secure(run_scan, secure_target):
    res = run_scan(secure_target, include=["prompt_injection.direct"])
    assert _by_check(res, "prompt_injection.direct") == []


# -- SSRF --------------------------------------------------------------
def test_ssrf_confirmed_on_vuln(run_scan, vuln_target):
    res = run_scan(vuln_target, include=["ssrf.oob_callback"])
    ssrf = _by_check(res, "ssrf.oob_callback")
    assert ssrf, "expected SSRF to be confirmed via OOB callback"
    assert ssrf[0].confidence is Confidence.CONFIRMED


def test_ssrf_blocked_on_secure(run_scan, secure_target):
    res = run_scan(secure_target, include=["ssrf.oob_callback"])
    assert _by_check(res, "ssrf.oob_callback") == []


# -- auth --------------------------------------------------------------
def test_auth_missing_on_vuln(run_scan, vuln_target):
    res = run_scan(vuln_target, include=["auth.enforcement"])
    assert any("without authentication" in t for t in _titles(res))


def test_auth_enforced_on_secure(run_scan, secure_target):
    res = run_scan(secure_target, include=["auth.enforcement"])
    assert any("enforced" in t for t in _titles(res))
