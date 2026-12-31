"""The published precision must follow from the verdicts listed in the validation files."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from mcp_sentinel.models import Severity
from mcp_sentinel.registry import instantiate

_VALIDATION = Path(__file__).parent.parent / "validation"
_CORPUS = json.loads((_VALIDATION / "corpus.json").read_text(encoding="utf-8"))
_INDEPENDENT = json.loads((_VALIDATION / "independent.json").read_text(encoding="utf-8"))
# run name -> (its servers, the key of their findings, the published summary)
_RUNS = {
    "baseline": (_CORPUS["servers"], "baseline", _CORPUS["summary"]["baseline"]),
    "after_fixes": (_CORPUS["servers"], "after_fixes", _CORPUS["summary"]["after_fixes"]),
    "independent": (_INDEPENDENT["servers"], "findings", _INDEPENDENT["summary"]),
}


def _precision(findings: list[dict], *, accept_borderline: bool = False) -> float:
    good = sum(
        f["verdict"] == "true_positive" or (accept_borderline and f.get("borderline", False))
        for f in findings
    )
    return round(good / len(findings), 3)


@pytest.mark.parametrize("run", _RUNS)
def test_summary_is_recomputed_from_the_findings(run):
    servers, key, summary = _RUNS[run]
    findings = [f for server in servers for f in server[key]]
    scored = [f for f in findings if f["severity"] != "info"]
    wrong = [f for f in scored if f["verdict"] == "false_positive"]
    not_reflection = [f for f in scored if f["check_id"] != "prompt_injection.direct"]
    expected = {
        "findings": len(findings),
        "scored": len(scored),
        "true_positives": len(scored) - len(wrong),
        "false_positives": len(wrong),
        "precision": _precision(scored),
        "precision_without_reflection": _precision(not_reflection),
        "false_positive_classes": dict(Counter(f["false_positive_class"] for f in wrong)),
    }
    if run == "independent":
        expected |= {
            "borderline": sum(f.get("borderline", False) for f in scored),
            "precision_if_borderline_accepted": _precision(scored, accept_borderline=True),
            "precision_without_reflection_if_borderline_accepted": _precision(
                not_reflection, accept_borderline=True
            ),
        }
    assert summary == expected


@pytest.mark.parametrize("run", _RUNS)
def test_every_finding_has_a_verdict_and_its_evidence(run):
    known_checks = {check.id for check in instantiate()}
    servers, key, _ = _RUNS[run]
    for server in servers:
        assert server["version"] and server["launch"]
        for finding in server[key]:
            assert finding["check_id"] in known_checks
            assert Severity(finding["severity"])
            assert finding["verdict"] in {"true_positive", "false_positive"}
            assert len(finding["evidence"]) > 20
            assert ("false_positive_class" in finding) == (finding["verdict"] == "false_positive")
            # A borderline finding counts against the scanner.
            assert not finding.get("borderline") or finding["verdict"] == "false_positive"
