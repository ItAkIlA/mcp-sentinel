"""External out-of-band SSRF mode (--oob-url) for remote targets."""

from __future__ import annotations

from mcp_sentinel.checks.ssrf import _oob_payload_url, _oob_token
from mcp_sentinel.models import Confidence, Severity, Target, Transport


def test_oob_payload_url_places_token_as_subdomain_and_path():
    url = _oob_payload_url("https://abc.oast.fun", "tok123")
    assert url == "https://tok123.abc.oast.fun/tok123"


def test_oob_payload_url_accepts_bare_host():
    url = _oob_payload_url("abc.oast.fun", "tok123")
    assert url.startswith("https://tok123.abc.oast.fun")


def test_oob_payload_url_preserves_port():
    url = _oob_payload_url("http://collab.local:8080", "t")
    assert "collab.local:8080" in url
    assert url.startswith("http://t.collab.local:8080")


def test_oob_token_is_dns_label_safe():
    tok = _oob_token("abc123def456", "fetch_url!!")
    assert tok.replace("-", "").isalnum()
    assert "_" not in tok and "!" not in tok


def test_external_oob_mode_emits_tentative_probe(run_scan, serve):
    from lab.servers import vulnerable_server

    target = serve(vulnerable_server.build(), name="vuln")
    # Switch target into external-OOB mode.
    target = target.model_copy(update={"oob_url": "https://abc123.oast.fun"})
    res = run_scan(target, include=["ssrf.oob_callback"])
    ssrf = [f for f in res.findings if f.check_id == "ssrf.oob_callback"]
    assert ssrf, "expected an OOB probe finding for the fetch tool"
    f = ssrf[0]
    assert f.severity is Severity.MEDIUM
    assert f.confidence is Confidence.TENTATIVE  # not confirmed: verified out of band
    token = f.evidence["correlation_token"]
    assert token in f.evidence["payload_url"]
    assert f.evidence["payload_url"].startswith(f"https://{token}.abc123.oast.fun")


def test_local_mode_unchanged_without_oob(run_scan, vuln_target):
    # No oob_url -> local canary path still CONFIRMED.
    res = run_scan(vuln_target, include=["ssrf.oob_callback"])
    ssrf = [f for f in res.findings if f.check_id == "ssrf.oob_callback"]
    assert ssrf and ssrf[0].confidence is Confidence.CONFIRMED


def test_target_model_accepts_oob_url():
    t = Target(name="x", transport=Transport.HTTP, url="https://e/mcp",
               oob_url="https://c.oast.fun")
    assert t.oob_url == "https://c.oast.fun"
