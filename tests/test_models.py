from datetime import UTC

import pytest
from pydantic import ValidationError

from mcp_sentinel.models import (
    Category,
    Confidence,
    Finding,
    ScanResult,
    Severity,
    Target,
    Transport,
)


def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO
    assert max([Severity.LOW, Severity.CRITICAL, Severity.INFO]) is Severity.CRITICAL


def test_http_target_requires_url():
    with pytest.raises(ValidationError):
        Target(name="x", transport=Transport.HTTP)


def test_stdio_target_requires_command():
    with pytest.raises(ValidationError):
        Target(name="x", transport=Transport.STDIO)
    t = Target(name="x", transport=Transport.STDIO, command=["python", "s.py"])
    assert t.command == ["python", "s.py"]
    assert t.authorized is False  # safe default


def _finding(sev: Severity) -> Finding:
    return Finding(
        check_id="c", title="t", severity=sev, confidence=Confidence.FIRM,
        category=Category.DISCOVERY, target="x", description="d", remediation="r",
    )


def test_scanresult_aggregation():
    t = Target(name="x", transport=Transport.HTTP, url="http://127.0.0.1/mcp")
    res = ScanResult(version="0.1.0", target=t)
    from datetime import datetime

    from mcp_sentinel.models import CheckResult

    now = datetime.now(UTC)
    res.check_results.append(
        CheckResult(check_id="c", target="x", started_at=now, finished_at=now,
                    findings=[_finding(Severity.LOW), _finding(Severity.CRITICAL)])
    )
    assert len(res.findings) == 2
    assert res.highest_severity is Severity.CRITICAL
    assert res.severity_counts()["critical"] == 1


def test_evidence_is_truncated():
    f = Finding(
        check_id="c", title="t", severity=Severity.LOW, confidence=Confidence.FIRM,
        category=Category.DISCOVERY, target="x", description="d", remediation="r",
        evidence={"blob": "A" * 5000},
    )
    assert f.evidence["blob"].endswith("<truncated>")
    assert len(f.evidence["blob"]) < 4100
