"""The published precision must follow from the verdicts listed in the corpus."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from mcp_sentinel.models import Severity
from mcp_sentinel.registry import instantiate

_CORPUS = json.loads(
    (Path(__file__).parent.parent / "validation" / "corpus.json").read_text(encoding="utf-8")
)
_RUNS = ["baseline", "after_fixes"]


def _precision(findings: list[dict]) -> float:
    good = sum(f["verdict"] == "true_positive" for f in findings)
    return round(good / len(findings), 3)


@pytest.mark.parametrize("run", _RUNS)
def test_summary_is_recomputed_from_the_findings(run):
    findings = [f for server in _CORPUS["servers"] for f in server[run]]
    scored = [f for f in findings if f["severity"] != "info"]
    wrong = [f for f in scored if f["verdict"] == "false_positive"]
    assert _CORPUS["summary"][run] == {
        "findings": len(findings),
        "scored": len(scored),
        "true_positives": len(scored) - len(wrong),
        "false_positives": len(wrong),
        "precision": _precision(scored),
        "precision_without_reflection": _precision(
            [f for f in scored if f["check_id"] != "prompt_injection.direct"]
        ),
        "false_positive_classes": dict(Counter(f["false_positive_class"] for f in wrong)),
    }


@pytest.mark.parametrize("run", _RUNS)
def test_every_finding_has_a_verdict_and_its_evidence(run):
    known_checks = {check.id for check in instantiate()}
    for server in _CORPUS["servers"]:
        assert server["version"] and server["launch"]
        for finding in server[run]:
            assert finding["check_id"] in known_checks
            assert Severity(finding["severity"])
            assert finding["verdict"] in {"true_positive", "false_positive"}
            assert len(finding["evidence"]) > 20
            assert ("false_positive_class" in finding) == (finding["verdict"] == "false_positive")
