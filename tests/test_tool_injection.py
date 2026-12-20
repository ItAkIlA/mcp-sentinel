"""Tool input injection: command injection, path traversal, SSTI."""

from __future__ import annotations

import pytest
from lab.servers import injectable_server

from mcp_sentinel.engine import Engine
from mcp_sentinel.models import Confidence, Severity
from mcp_sentinel.registry import instantiate


@pytest.fixture
def injectable_target(serve):
    return serve(injectable_server.build(), name="injectable")


def _by_vuln(res):
    return {f.evidence.get("vulnerability"): f
            for f in res.findings if f.check_id == "tool_injection.probe"}


def test_detects_command_injection(run_scan, injectable_target):
    res = run_scan(injectable_target, include=["tool_injection.probe"])
    f = _by_vuln(res)
    assert "command-injection" in f
    assert f["command-injection"].severity is Severity.CRITICAL
    assert f["command-injection"].confidence is Confidence.CONFIRMED
    assert f["command-injection"].cwe == "CWE-78"


def test_detects_path_traversal(run_scan, injectable_target):
    f = _by_vuln(run_scan(injectable_target, include=["tool_injection.probe"]))
    assert "path-traversal" in f
    assert f["path-traversal"].severity is Severity.HIGH
    assert f["path-traversal"].cwe == "CWE-22"


def test_detects_ssti(run_scan, injectable_target):
    f = _by_vuln(run_scan(injectable_target, include=["tool_injection.probe"]))
    assert "ssti" in f
    assert f["ssti"].cwe == "CWE-1336"
    assert "SSENTINEL" in f["ssti"].evidence["payload"] or "MCPSENTINEL" in f["ssti"].evidence["payload"]


def test_no_false_positive_on_reflector(run_scan, vuln_target):
    """The vulnerable lab's echo tool reflects input but does not execute it."""
    res = run_scan(vuln_target, include=["tool_injection.probe"])
    assert [f for f in res.findings if f.check_id == "tool_injection.probe"] == []


def test_no_false_positive_on_secure(run_scan, secure_target):
    res = run_scan(secure_target, include=["tool_injection.probe"])
    assert [f for f in res.findings if f.check_id == "tool_injection.probe"] == []


def test_skipped_without_authorization(serve, run_scan):
    target = serve(injectable_server.build(), authorized=False, name="unauth")
    res = Engine(instantiate()).scan(target)
    skipped = {cr.check_id for cr in res.check_results if cr.skipped_reason}
    assert "tool_injection.probe" in skipped
    assert all(f.check_id != "tool_injection.probe" for f in res.findings)
