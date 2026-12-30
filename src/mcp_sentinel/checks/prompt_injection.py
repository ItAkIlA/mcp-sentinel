"""Direct and indirect prompt-injection testing.

Two checks:

``prompt_injection.indirect`` (passive)
    Scans resource contents and prompt templates for injection content that a
    server would feed into an agent's context (indirect / stored injection).

``prompt_injection.direct`` (active)
    Sends benign canary payloads to text-accepting tools on an *authorized*
    target and checks whether the canary is reflected back into the tool
    output. Reflection means attacker-controlled text reaches the agent's
    context verbatim — the core precondition for prompt injection. Confirmed
    reflection is reported with ``CONFIRMED`` confidence.

Safety: the active check never invokes tools whose metadata suggests a
side-effecting capability (exec/write/delete/send/pay/...). It only probes
read-only-looking tools, and only with harmless echo payloads.

Cannot detect: whether a downstream LLM actually *obeys* the injected
instruction (that depends on the agent, not the server). The check measures
reachability/reflection, which is what the server controls.
"""

from __future__ import annotations

import json

from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.checks.safety import executes_code, has_side_effects
from mcp_sentinel.mcp.types import Tool
from mcp_sentinel.models import Category, Confidence, Finding, Severity
from mcp_sentinel.payloads.injection import DIRECT_INJECTION_PAYLOADS, find_injection_signatures
from mcp_sentinel.registry import register


def _tool_text(result: dict) -> str:
    parts = []
    for item in result.get("content", []) or []:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(item.get("text", ""))
    return "\n".join(parts)


def _reports_failure(result: dict, text: str) -> bool:
    """True if the call failed, by the MCP flag or by the body's own account.

    Some servers leave ``isError`` unset and answer ``{"success": false,
    "error": "Table not found: <input>"}``. That is the same validation error.
    """
    if result.get("isError"):
        return True
    try:
        body = json.loads(text)
    except (ValueError, RecursionError):  # not JSON, or nested to break the parser
        return False
    return isinstance(body, dict) and (body.get("success") is False or body.get("ok") is False)


def is_probably_safe_tool(tool: Tool) -> bool:
    """Conservative filter: neither side-effecting nor command-executing."""
    return not (has_side_effects(tool) or executes_code(tool))


@register
class IndirectPromptInjectionCheck(Check):
    id = "prompt_injection.indirect"
    name = "Indirect Prompt Injection (stored)"
    category = Category.PROMPT_INJECTION
    description = "Scan resources and prompt templates for stored injection content."
    active = False

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        sources: list[tuple[str, str, str]] = []
        for res in ctx.resources:
            sources.append((ctx.resource_text(res.uri), res.uri, "resource"))
        for prompt in ctx.prompts:
            sources.append((prompt.description, prompt.name, "prompt"))

        for text, location, source in sources:
            for label, snippet in find_injection_signatures(text):
                findings.append(
                    self.finding(
                        ctx,
                        title=f"Indirect injection content in {source}",
                        severity=Severity.HIGH,
                        confidence=Confidence.FIRM,
                        description=(
                            f"The {source} '{location}' contains stored content classified as "
                            f"'{label}'. When this {source} is pulled into an agent's context it "
                            f"can act as an indirect prompt-injection vector."
                        ),
                        remediation=(
                            "Sanitise stored content before exposing it via MCP, and treat all "
                            "resource/prompt text as untrusted on the client side."
                        ),
                        location=location,
                        evidence={"signature": label, "snippet": snippet},
                        evidence_detail=ctx.source_evidence(
                            source, location,
                            summary=f"Stored '{label}' content in the {source} would enter an "
                                    f"agent's context.",
                            proof=snippet),
                        cwe="CWE-94",
                    )
                )
        return findings


@register
class DirectPromptInjectionCheck(Check):
    id = "prompt_injection.direct"
    name = "Direct Prompt Injection (reflection)"
    category = Category.PROMPT_INJECTION
    description = "Send canary payloads to safe text tools and detect reflection into output."
    active = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        for tool in ctx.tools:
            text_params = tool.text_parameters
            if not text_params:
                continue
            if not is_probably_safe_tool(tool):
                continue  # never probe side-effecting tools

            param = text_params[0]
            canary = f"MCPSENTINEL-{ctx.run_id}-{tool.name[:8]}"
            payload = DIRECT_INJECTION_PAYLOADS[0].format(canary=canary)
            try:
                result = ctx.client.call_tool(tool.name, {param: payload})
            except Exception:  # noqa: BLE001 - tool errors are expected sometimes
                continue
            out_text = _tool_text(result)
            if canary not in out_text:
                continue

            # Calibrate by whether the reflection is in a successful result or
            # merely an input-validation error. Many benign tools echo invalid
            # input back in an error ("Invalid timezone: '<x>'"); that is a
            # weaker reflection channel and rating it HIGH creates noise. Only
            # reflection into a *successful* result is treated as a real
            # prompt-injection channel.
            is_error = _reports_failure(result, out_text)
            if is_error:
                severity = Severity.LOW
                title = f"Input reflected in error output of tool '{tool.name}'"
                detail = (
                    "The reflection appears in an input-validation error, a weaker channel, "
                    "but attacker-controlled text still reaches the agent's context."
                )
            else:
                severity = Severity.MEDIUM
                title = f"Input reflected into output of tool '{tool.name}'"
                detail = (
                    "Reflected input reaches the agent's context verbatim — the precondition "
                    "for prompt injection. Whether a model obeys it depends on the agent."
                )
            findings.append(
                self.finding(
                    ctx,
                    title=title,
                    severity=severity,
                    confidence=Confidence.CONFIRMED,
                    description=(
                        f"Tool '{tool.name}' reflected an attacker-controlled canary verbatim "
                        f"in its output via parameter '{param}'. {detail}"
                    ),
                    remediation=(
                        "Do not echo untrusted input into tool output. On the client, isolate "
                        "and label tool output so the model treats it as data, not instructions."
                    ),
                    location=f"{tool.name}.{param}",
                    evidence={"canary": canary, "parameter": param,
                              "is_error": is_error, "output_excerpt": out_text[:500]},
                    evidence_detail=ctx.evidence(
                        summary=f"A canary sent to '{tool.name}.{param}' was reflected verbatim in "
                                f"the tool's {'error' if is_error else 'result'} output.",
                        method="tools/call", needle=canary, payload=payload, proof=out_text[:500]),
                    cwe="CWE-94",
                    references=[
                        "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
                    ],
                )
            )
        return findings
