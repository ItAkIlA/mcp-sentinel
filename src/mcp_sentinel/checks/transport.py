"""Transport security checks.

Two checks covering MCP-specific transport weaknesses:

``transport.plaintext`` (passive)
    Flags an HTTP MCP endpoint reachable at a non-loopback host over plaintext
    ``http://``. Tokens, tool arguments and tool output would travel in the
    clear. Loopback endpoints are not flagged (local dev/lab).

``transport.origin_validation`` (active)
    The MCP Streamable HTTP spec requires servers to validate the ``Origin``
    header to prevent DNS-rebinding attacks (a malicious web page rebinding to
    a victim's local MCP server). This check sends a read-only ``tools/list``
    with a spoofed ``Origin`` and reports if the server still answers. A
    refusal only counts as validation if the same request succeeds without the
    spoofed header; any other error is reported as inconclusive.

Cannot detect: TLS *configuration* weaknesses (cipher suites, cert validity) —
only whether transport is encrypted at all; and Origin validation enforced by
a proxy in front of the server rather than the server itself.
"""

from __future__ import annotations

import ipaddress
import urllib.parse
from typing import TYPE_CHECKING

from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.mcp.client import HTTPClient
from mcp_sentinel.mcp.types import MCPError, is_tool_listing
from mcp_sentinel.models import Category, Confidence, Finding, Severity, Transport
from mcp_sentinel.registry import register

if TYPE_CHECKING:
    from mcp_sentinel.mcp.exchange import Exchange

_SPOOFED_ORIGIN = "https://mcp-sentinel.test"


def _is_refusal(error: MCPError) -> bool:
    """True for an explicit client-side refusal, not a timeout or server fault."""
    if error.code is not None and 400 <= error.code < 500:
        return error.code not in (408, 429)
    return "forbidden" in str(error).lower()


def _host_is_local(host: str) -> bool:
    if host in ("localhost", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        return False


@register
class PlaintextTransportCheck(Check):
    id = "transport.plaintext"
    name = "Plaintext transport"
    category = Category.TRANSPORT
    description = "Flag an MCP endpoint served over plaintext HTTP to a non-loopback host."
    active = False

    def run(self, ctx: CheckContext) -> list[Finding]:
        if ctx.target.transport != Transport.HTTP or not ctx.target.url:
            return []
        parsed = urllib.parse.urlparse(ctx.target.url)
        if parsed.scheme != "http":
            return []
        host = parsed.hostname or ""
        if _host_is_local(host):
            return []  # local dev/lab over http is expected
        return [
            self.finding(
                ctx,
                title="MCP endpoint served over plaintext HTTP",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                description=(
                    f"The endpoint '{ctx.target.url}' uses plaintext http:// to a non-loopback "
                    f"host. Bearer tokens, tool arguments and tool output are transmitted "
                    f"unencrypted and can be intercepted."
                ),
                remediation="Serve the MCP endpoint over HTTPS (TLS) and redirect http to https.",
                location=host,
                evidence={"url": ctx.target.url, "scheme": "http"},
                evidence_detail=ctx.evidence(
                    summary="The configured endpoint uses the http:// scheme to a non-loopback host.",
                    payload=ctx.target.url, exchanges=[]),
                cwe="CWE-319",
                references=["https://cwe.mitre.org/data/definitions/319.html"],
            )
        ]


@register
class OriginValidationCheck(Check):
    id = "transport.origin_validation"
    name = "Origin validation (DNS rebinding)"
    category = Category.TRANSPORT
    description = "Test whether the server validates the Origin header (DNS-rebinding protection)."
    active = True
    active_requests = "initialize and tools/list with a spoofed Origin header"

    def _probe(self, ctx: CheckContext,
               extra_headers: dict[str, str]) -> tuple[MCPError | None, Exchange | None]:
        """List tools from a short-lived client sharing the scan's recorder.

        Returns ``(error, exchange)`` where ``exchange`` is the probe's last
        recorded exchange, used as evidence.
        """
        client = HTTPClient(
            url=ctx.target.url or "",
            auth_token=ctx.target.auth_token,
            headers={**ctx.target.headers, **extra_headers},
            timeout=ctx.client.timeout if isinstance(ctx.client, HTTPClient) else 15.0,
            oauth=ctx.target.oauth,
            min_interval=getattr(ctx.client, "min_interval", 0.0),
            recorder=ctx.client.recorder,
        )
        error: MCPError | None = None
        try:
            client.initialize()
            if not is_tool_listing(client.call("tools/list")):
                error = MCPError("response was not a tool listing")
        except MCPError as e:
            error = e
        return error, ctx.client.recorder.last

    def _inconclusive(self, ctx: CheckContext, error: MCPError,
                      exchange: Exchange | None) -> Finding:
        return self.finding(
            ctx,
            title="Origin validation test inconclusive",
            severity=Severity.INFO,
            confidence=Confidence.TENTATIVE,
            description=(
                f"The request carrying a spoofed Origin ('{_SPOOFED_ORIGIN}') failed "
                f"({error}), but the failure could not be attributed to Origin validation. "
                f"This neither proves nor rules out DNS-rebinding exposure."
            ),
            remediation="Re-run the check, or verify Origin validation manually.",
            evidence={"spoofed_origin": _SPOOFED_ORIGIN, "result": str(error)},
            evidence_detail=ctx.evidence(
                summary="The spoofed-Origin probe failed for a reason unrelated to Origin validation.",
                exchanges=[exchange] if exchange else [], proof=str(error)),
        )

    def run(self, ctx: CheckContext) -> list[Finding]:
        if ctx.target.transport != Transport.HTTP or not ctx.target.url:
            return []

        error, probe = self._probe(ctx, {"Origin": _SPOOFED_ORIGIN})
        if error is not None:
            # Only an explicit refusal that disappears without the spoofed
            # Origin is attributable to Origin validation.
            if not _is_refusal(error) or self._probe(ctx, {})[0] is not None:
                return [self._inconclusive(ctx, error, probe)]
            return [
                self.finding(
                    ctx,
                    title="Origin validation enforced",
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    description=(
                        f"The server rejected a request carrying a spoofed Origin "
                        f"('{_SPOOFED_ORIGIN}'), indicating Origin validation is in place."
                    ),
                    remediation="No action required.",
                    evidence={"spoofed_origin": _SPOOFED_ORIGIN, "result": "rejected"},
                    evidence_detail=ctx.evidence(
                        summary="A request carrying a spoofed Origin was rejected; the same request "
                                "without it succeeded.",
                        exchanges=[probe] if probe else [], proof=str(error)),
                )
            ]
        return [
            self.finding(
                ctx,
                title="Missing Origin validation (DNS-rebinding risk)",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                description=(
                    f"The server answered a request carrying a spoofed Origin "
                    f"('{_SPOOFED_ORIGIN}'). Per the MCP spec, Streamable HTTP servers must "
                    f"validate Origin to prevent DNS-rebinding attacks, where a malicious web "
                    f"page rebinds DNS to reach a victim's local MCP server."
                ),
                remediation=(
                    "Validate the Origin header against an allow-list and reject unknown origins; "
                    "bind local servers to 127.0.0.1."
                ),
                location=urllib.parse.urlparse(ctx.target.url).hostname or ctx.target.url,
                evidence={"spoofed_origin": _SPOOFED_ORIGIN, "result": "accepted"},
                evidence_detail=ctx.evidence(
                    summary="The server answered a request carrying a spoofed Origin header.",
                    exchanges=[probe] if probe else [],
                    proof=f"HTTP 200 answered with Origin: {_SPOOFED_ORIGIN}"),
                cwe="CWE-350",
                references=[
                    "https://modelcontextprotocol.io/",
                    "https://cwe.mitre.org/data/definitions/350.html",
                ],
            )
        ]
