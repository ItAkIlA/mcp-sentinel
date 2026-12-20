"""Transport security checks: plaintext HTTP and Origin validation."""

from __future__ import annotations

from mcp_sentinel.checks.base import CheckContext
from mcp_sentinel.checks.transport import PlaintextTransportCheck
from mcp_sentinel.mcp.client import HTTPClient
from mcp_sentinel.models import Confidence, Severity, Target, Transport


def _ctx(url: str | None, transport: Transport = Transport.HTTP,
         command=None) -> CheckContext:
    t = Target(name="t", transport=transport, url=url, command=command)
    client = HTTPClient(url) if url else HTTPClient("http://127.0.0.1:1/mcp")
    return CheckContext(target=t, client=client, run_id="x")


# --- plaintext (passive) ---------------------------------------------
def test_plaintext_remote_http_flagged():
    findings = PlaintextTransportCheck().run(_ctx("http://mcp.example.com/mcp"))
    assert findings and findings[0].severity is Severity.HIGH
    assert findings[0].cwe == "CWE-319"


def test_https_not_flagged():
    assert PlaintextTransportCheck().run(_ctx("https://mcp.example.com/mcp")) == []


def test_loopback_http_not_flagged():
    assert PlaintextTransportCheck().run(_ctx("http://127.0.0.1:9100/mcp")) == []
    assert PlaintextTransportCheck().run(_ctx("http://localhost:9100/mcp")) == []


def test_private_host_http_not_flagged():
    # Private-range hosts are internal networks, treated as non-public here.
    assert PlaintextTransportCheck().run(_ctx("http://10.0.0.5/mcp")) == []


def test_plaintext_skips_stdio():
    assert PlaintextTransportCheck().run(
        _ctx(None, transport=Transport.STDIO, command=["python", "s.py"])) == []


# --- origin validation (active, integration) -------------------------
def test_origin_validation_missing_on_vuln(run_scan, vuln_target):
    res = run_scan(vuln_target, include=["transport.origin_validation"])
    f = [x for x in res.findings if x.check_id == "transport.origin_validation"]
    assert f and f[0].severity is Severity.MEDIUM
    assert f[0].confidence is Confidence.CONFIRMED
    assert "DNS-rebinding" in f[0].title


def test_origin_validation_enforced_on_secure(run_scan, secure_target):
    res = run_scan(secure_target, include=["transport.origin_validation"])
    f = [x for x in res.findings if x.check_id == "transport.origin_validation"]
    assert f and f[0].severity is Severity.INFO
    assert "enforced" in f[0].title


def test_secure_target_has_no_high_or_critical(run_scan, secure_target):
    """Adding transport checks must not introduce false high/critical findings."""
    res = run_scan(secure_target)
    sev = res.severity_counts()
    assert sev["critical"] == 0
    assert sev["high"] == 0
