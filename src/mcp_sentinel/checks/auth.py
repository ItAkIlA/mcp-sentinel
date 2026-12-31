"""Authentication and authorization testing.

Active. Probes whether the MCP server enforces authentication on protected
operations. Probes are limited to read-only methods (``tools/list`` /
``resources/list``) so testing never triggers side effects.

Logic (HTTP transport):
* Call ``tools/list`` with no credentials.
    * Succeeds while a token is configured  -> broken access control (the
      server serves protected data without credentials). CONFIRMED / HIGH.
    * Succeeds with no token configured      -> server requires no auth at
      all. FIRM / MEDIUM.
    * Rejected (401/403)                     -> auth is enforced. INFO.
    * Any other error (timeout, 5xx, ...)    -> inconclusive. TENTATIVE / INFO.

Cannot detect: fine-grained authorization flaws between distinct principals
(the framework authenticates as a single operator), token scope/lifetime
issues, or auth enforced at a network layer in front of the server. stdio
targets have no transport-level auth, reported as INFO.
"""

from __future__ import annotations

from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.mcp.client import HTTPClient
from mcp_sentinel.mcp.types import MCPError, is_tool_listing
from mcp_sentinel.models import Category, Confidence, Finding, Severity, Transport
from mcp_sentinel.registry import register


def _is_auth_rejection(error: MCPError) -> bool:
    """True for an explicit credentials refusal, not a timeout or server fault."""
    message = str(error).lower()
    return error.code in (401, 403) or any(
        word in message for word in ("unauthorized", "unauthenticated", "forbidden")
    )


@register
class AuthCheck(Check):
    id = "auth.enforcement"
    name = "Authentication & Authorization Testing"
    category = Category.AUTH
    description = "Probe whether protected MCP operations require valid credentials."
    active = True
    active_requests = "tools/list without credentials"

    def run(self, ctx: CheckContext) -> list[Finding]:
        if ctx.target.transport != Transport.HTTP or not isinstance(ctx.client, HTTPClient):
            return [
                self.finding(
                    ctx,
                    title="Auth testing not applicable (non-HTTP transport)",
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    description=(
                        "The target uses a non-HTTP transport, which has no transport-level "
                        "authentication to test. Review the host process's access controls instead."
                    ),
                    remediation="Ensure local MCP servers are only reachable by trusted processes.",
                    evidence_detail=ctx.evidence(
                        summary="Non-HTTP transport has no transport-level authentication to test.",
                        exchanges=[]),
                )
            ]

        client = ctx.client
        token_configured = bool(ctx.target.auth_token or ctx.target.oauth)

        # Probe without credentials.
        unauth_ok = False
        error = MCPError("response was not a tool listing")
        try:
            unauth_ok = is_tool_listing(client.call("tools/list", auth_token=None))
        except MCPError as e:
            error = e
        status = error.code

        if unauth_ok and token_configured:
            return [
                self.finding(
                    ctx,
                    title="Broken authentication: protected data served without credentials",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    description=(
                        "The server returned tool metadata for an unauthenticated request even "
                        "though a bearer token is configured for this target. Authentication is "
                        "not enforced on protected operations."
                    ),
                    remediation=(
                        "Enforce authentication on every method except the initial handshake; "
                        "reject requests lacking a valid token with 401."
                    ),
                    evidence={"probe": "tools/list without Authorization header", "result": "200"},
                    evidence_detail=ctx.evidence(
                        summary="tools/list returned a tool listing to a request with no "
                                "Authorization header, though a token is configured.",
                        method="tools/list",
                        proof="HTTP 200 with a tool listing and no Authorization header"),
                    cwe="CWE-306",
                    references=["https://cwe.mitre.org/data/definitions/306.html"],
                )
            ]

        if unauth_ok and not token_configured:
            return [
                self.finding(
                    ctx,
                    title="Server exposes operations without authentication",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.FIRM,
                    description=(
                        "The server responds to tool enumeration with no credentials and no token "
                        "was configured. Any party able to reach the endpoint can enumerate and "
                        "potentially invoke tools."
                    ),
                    remediation=(
                        "Require authentication (e.g. OAuth / bearer token) for the MCP endpoint, "
                        "or ensure it is bound to loopback and not network-reachable."
                    ),
                    evidence={"probe": "tools/list without Authorization header", "result": "200"},
                    evidence_detail=ctx.evidence(
                        summary="tools/list returned a tool listing with no credentials and none "
                                "configured for the target.",
                        method="tools/list",
                        proof="HTTP 200 with a tool listing and no Authorization header"),
                    cwe="CWE-306",
                )
            ]

        if not _is_auth_rejection(error):
            return [
                self.finding(
                    ctx,
                    title="Authentication test inconclusive",
                    severity=Severity.INFO,
                    confidence=Confidence.TENTATIVE,
                    description=(
                        f"The unauthenticated tools/list request failed ({error}), but not with "
                        f"an authentication error. This neither proves nor rules out that "
                        f"authentication is enforced."
                    ),
                    remediation="Re-run the check, or verify authentication manually.",
                    evidence={"probe": "tools/list without Authorization header",
                              "result": str(error)},
                    evidence_detail=ctx.evidence(
                        summary="The unauthenticated tools/list probe failed without an "
                                "authentication error.",
                        method="tools/list", proof=str(error)),
                )
            ]

        # Rejected without credentials.
        return [
            self.finding(
                ctx,
                title="Authentication enforced on protected operations",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                description=(
                    f"The server rejected an unauthenticated tools/list request"
                    f"{f' (status {status})' if status else ''}. Authentication appears enforced."
                ),
                remediation="No action required; verify authorization granularity separately.",
                evidence={"probe": "tools/list without Authorization header",
                          "result": str(status or "rejected")},
                evidence_detail=ctx.evidence(
                    summary="The unauthenticated tools/list probe was rejected.",
                    method="tools/list", proof=str(status or "rejected")),
            )
        ]
