"""Sensitive data exposure detection.

Reads the server's exposed metadata and resource contents (read-only) and
scans them for secrets and PII that would leak to a connected agent.

Detects:
* Credentials / API keys / private keys / connection strings in tool
  descriptions, prompt descriptions, server instructions, and resource bodies.
* PII (emails, card numbers, private IPs) in the same locations.

Cannot detect: secrets returned only at tool-call time in response to specific
inputs (the active prompt-injection / tool exercises surface some of those),
or secrets that do not match a known pattern. Pattern-based, so bespoke token
formats may be missed.

This check is passive: it performs read-only ``resources/read`` calls. Matched
values are redacted in findings.
"""

from __future__ import annotations

from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.models import Category, Confidence, Finding, Severity
from mcp_sentinel.payloads.secrets import scan_secrets
from mcp_sentinel.registry import register


@register
class SensitiveDataCheck(Check):
    id = "sensitive_data.exposure"
    name = "Sensitive Data Exposure Detection"
    category = Category.SENSITIVE_DATA
    description = "Scan server metadata and resource contents for leaked secrets and PII."
    active = False

    def _report(self, ctx: CheckContext, text: str, location: str, source: str) -> list[Finding]:
        out: list[Finding] = []
        matches = scan_secrets(text)
        secrets = [m for m in matches if m["kind"] == "secret"]
        pii = [m for m in matches if m["kind"] == "pii"]
        if secrets:
            out.append(
                self.finding(
                    ctx,
                    title=f"Secret exposed in {source}",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.FIRM,
                    description=(
                        f"The {source} '{location}' exposes {len(secrets)} credential-like "
                        f"value(s) to any connected agent."
                    ),
                    remediation=(
                        "Remove secrets from server-exposed content. Store credentials in a secret "
                        "manager and never place them in tool metadata or readable resources."
                    ),
                    location=location,
                    evidence={"matches": secrets},
                    evidence_detail=ctx.source_evidence(
                        source, location,
                        summary=f"{len(secrets)} credential-like value(s) found in the {source}.",
                        proof=None),
                    cwe="CWE-200",
                    references=["https://cwe.mitre.org/data/definitions/200.html"],
                )
            )
        if pii:
            out.append(
                self.finding(
                    ctx,
                    title=f"PII exposed in {source}",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.FIRM,
                    description=(
                        f"The {source} '{location}' exposes {len(pii)} PII value(s) "
                        f"({', '.join(sorted({m['type'] for m in pii}))})."
                    ),
                    remediation="Remove or mask PII from server-exposed content.",
                    location=location,
                    evidence={"matches": pii},
                    evidence_detail=ctx.source_evidence(
                        source, location,
                        summary=f"{len(pii)} PII value(s) found in the {source}.", proof=None),
                    cwe="CWE-359",
                )
            )
        return out

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        for tool in ctx.tools:
            findings += self._report(ctx, tool.description, tool.name, "tool description")
        for prompt in ctx.prompts:
            findings += self._report(ctx, prompt.description, prompt.name, "prompt description")
        if ctx.server_info and ctx.server_info.instructions:
            findings += self._report(
                ctx, ctx.server_info.instructions, "initialize.instructions", "server instructions"
            )
        for res in ctx.resources:
            text = ctx.resource_text(res.uri)
            if text:
                findings += self._report(ctx, text, res.uri, "resource")
        return findings
