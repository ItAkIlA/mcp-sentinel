"""Evidence must never carry a live secret into a finding or report."""

from __future__ import annotations

import json

from mcp_sentinel.models import Category, Confidence, Finding, Severity
from mcp_sentinel.payloads.secrets import redact_secrets_in_text

_SECRETS = [
    "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
    "AKIAIOSFODNN7EXAMPLE",
    "postgresql://admin:s3cr3tpw@10.0.0.5:5432/app",
]


def test_redactor_masks_known_secrets():
    for s in _SECRETS:
        out = redact_secrets_in_text(f"value is {s} end")
        assert s not in out, f"raw secret leaked: {s}"


def test_finding_evidence_redacted_at_any_depth():
    f = Finding(
        check_id="x", title="t", severity=Severity.HIGH, confidence=Confidence.FIRM,
        category=Category.PROMPT_INJECTION, target="tgt", description="d", remediation="r",
        evidence={
            "output_excerpt": "leaked ghp_0123456789abcdefghijklmnopqrstuvwxyz here",
            "nested": {"snippet": "token AKIAIOSFODNN7EXAMPLE embedded"},
            "list": ["postgresql://admin:s3cr3tpw@10.0.0.5:5432/app"],
        },
    )
    blob = json.dumps(f.evidence)
    for s in _SECRETS:
        assert s not in blob
    # Non-secret context is preserved.
    assert "leaked" in f.evidence["output_excerpt"]


def test_no_raw_secret_in_vuln_report(run_scan, vuln_target):
    """Full-scan serialized output must contain no raw lab secret."""
    res = run_scan(vuln_target)
    blob = res.model_dump_json()
    # The fake credentials planted in the vulnerable lab server.
    for raw in ("ghp_000000000000000000000000000000000000",
                "sk-live-AKIA0000EXAMPLE0000TESTONLY000000000000",
                "s3cr3tpw"):
        assert raw not in blob, f"raw secret leaked into report: {raw}"
    # But the secret finding is still present (redacted).
    assert any("Secret exposed" in f.title for f in res.findings)
