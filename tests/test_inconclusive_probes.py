"""A probe that merely errors is not evidence, so it must not be CONFIRMED."""

from __future__ import annotations

import pytest

from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.models import Confidence, Severity

_ORIGIN = "transport.origin_validation"
_AUTH = "auth.enforcement"


class ScriptedServer(MCPServer):
    """Answer normally, except when ``trigger(method, headers)`` matches."""

    def __init__(self, trigger, status, body, **kwargs):
        super().__init__("scripted", **kwargs)
        self._trigger, self._status, self._body = trigger, status, body

    def handle_message(self, msg, headers):
        if self._trigger(msg.get("method"), headers):
            return self._status, self._body
        return super().handle_message(msg, headers)


def _has_origin(method, headers):
    return headers.get("Origin") is not None


def _no_token(method, headers):
    return method == "tools/list" and not headers.get("Authorization")


def _rpc_error(message):
    return {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": message}}


# Responses that say nothing about whether the control under test exists.
_UNINFORMATIVE = [
    pytest.param(500, {"error": "boom"}, id="http-500"),
    pytest.param(503, {"error": "busy"}, id="http-503"),
    pytest.param(429, {"error": "slow down"}, id="http-429"),
    pytest.param(200, _rpc_error("internal failure"), id="rpc-error"),
    pytest.param(200, None, id="empty-body"),
]


def _only(res):
    assert not res.errors
    assert len(res.findings) == 1
    return res.findings[0]


# --- Origin validation -------------------------------------------------
@pytest.mark.parametrize(("status", "body"), _UNINFORMATIVE)
def test_origin_probe_error_is_inconclusive(run_scan, serve, status, body):
    f = _only(run_scan(serve(ScriptedServer(_has_origin, status, body)), include=[_ORIGIN]))
    assert f.severity is Severity.INFO
    assert f.confidence is Confidence.TENTATIVE
    assert "inconclusive" in f.title


@pytest.mark.parametrize("status", [400, 403])
def test_origin_rejection_with_working_control_is_enforced(run_scan, serve, status):
    server = ScriptedServer(_has_origin, status, {"error": "no"})
    f = _only(run_scan(serve(server), include=[_ORIGIN]))
    assert "enforced" in f.title
    assert f.confidence is Confidence.CONFIRMED


def test_auth_rejection_is_not_mistaken_for_origin_validation(run_scan, serve):
    """tools/list is 401 with or without a spoofed Origin: proves nothing."""
    server = MCPServer("needs-auth", require_auth=True, token="t0ken")
    f = _only(run_scan(serve(server), include=[_ORIGIN]))
    assert f.confidence is Confidence.TENTATIVE
    assert "inconclusive" in f.title


# --- authentication ----------------------------------------------------
@pytest.mark.parametrize(("status", "body"), _UNINFORMATIVE)
def test_auth_probe_error_is_inconclusive(run_scan, serve, status, body):
    target = serve(ScriptedServer(_no_token, status, body), auth_token="t0ken")
    f = _only(run_scan(target, include=[_AUTH]))
    assert f.severity is Severity.INFO
    assert f.confidence is Confidence.TENTATIVE
    assert "inconclusive" in f.title


@pytest.mark.parametrize(
    ("status", "body"),
    [(401, {}), (403, {}), (200, _rpc_error("Unauthorized: missing token"))],
)
def test_explicit_auth_rejection_is_enforced(run_scan, serve, status, body):
    target = serve(ScriptedServer(_no_token, status, body), auth_token="t0ken")
    f = _only(run_scan(target, include=[_AUTH]))
    assert "enforced" in f.title
    assert f.confidence is Confidence.CONFIRMED
