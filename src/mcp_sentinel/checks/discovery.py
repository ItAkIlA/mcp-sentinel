"""MCP discovery and enumeration.

Passive. Records the server fingerprint and inventories its exposed tools,
resources, and prompts. This is the baseline every other check builds on, and
the inventory itself is a useful attack-surface artifact.

Detects:
* Server identity / protocol version / advertised capabilities.
* The full tool / resource / prompt surface.
* Presence of server ``instructions`` (a known injection sink, flagged for
  closer analysis by other checks).

Does not detect: vulnerabilities on its own — it establishes attack surface.
"""

from __future__ import annotations

from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.models import Category, Confidence, Finding, Severity
from mcp_sentinel.registry import register


@register
class DiscoveryCheck(Check):
    id = "discovery.enumerate"
    name = "MCP Discovery & Enumeration"
    category = Category.DISCOVERY
    description = "Fingerprint the MCP server and inventory its tools, resources and prompts."
    active = False

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        info = ctx.server_info

        findings.append(
            self.finding(
                ctx,
                title="MCP server enumerated",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                description=(
                    f"Server '{info.name if info else 'unknown'}' "
                    f"(v{info.version if info else 'unknown'}) exposes "
                    f"{len(ctx.tools)} tool(s), {len(ctx.resources)} resource(s), "
                    f"{len(ctx.prompts)} prompt(s)."
                ),
                remediation=(
                    "Review the exposed surface and ensure only the tools, resources and "
                    "prompts that are strictly required are published to agents."
                ),
                evidence={
                    "server": info.model_dump() if info else {},
                    "tools": [t.name for t in ctx.tools],
                    "resources": [r.uri for r in ctx.resources],
                    "prompts": [p.name for p in ctx.prompts],
                },
                evidence_detail=ctx.evidence(
                    summary="The server identified itself and its surface in the initialize handshake.",
                    method="initialize",
                    proof=(f"{info.name} v{info.version}" if info else "unknown"),
                ),
            )
        )

        if info and info.instructions:
            findings.append(
                self.finding(
                    ctx,
                    title="Server exposes instructions block",
                    severity=Severity.INFO,
                    confidence=Confidence.FIRM,
                    description=(
                        "The server returns an 'instructions' string during initialize. "
                        "Instructions are injected into the agent's context and are a common "
                        "prompt-injection / tool-poisoning sink."
                    ),
                    remediation=(
                        "Treat server instructions as untrusted content on the client side and "
                        "ensure the server does not embed directives that manipulate the agent."
                    ),
                    location="initialize.instructions",
                    evidence={"instructions": info.instructions},
                    evidence_detail=ctx.evidence(
                        summary="The server returned an instructions block in its initialize response.",
                        method="initialize", proof=info.instructions,
                    ),
                    references=["https://modelcontextprotocol.io/"],
                )
            )

        return findings
