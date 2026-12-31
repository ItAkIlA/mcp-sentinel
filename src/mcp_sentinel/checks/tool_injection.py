"""Tool input injection testing.

Active. Unlike ``excessive_permissions`` (which only reads metadata), this
check actually injects crafted values into tool parameters to confirm:

* command injection  (CWE-78)   — shell metacharacters / command substitution
* path traversal     (CWE-22)   — ``../`` sequences reaching a file read
* server-side template injection (CWE-1336) — ``{{ expr }}`` being evaluated

Payloads are non-destructive: command injection uses ``echo`` substitution and
arithmetic expansion only; path traversal targets the read-only ``/etc/passwd``
signature; SSTI uses an arithmetic expression. Each result is distinguished
from mere reflection by a strict discriminator (the computed/substituted
marker must appear WITHOUT the literal payload expression), which keeps the
check from false-positiving on tools that simply echo their input.

Active and gated on authorization. The check only calls tools the operator
allowed, and skips those whose metadata suggests a side effect (delete/write/
send/pay/...) even though the payloads themselves are benign.

Cannot detect: injection that produces no observable output (fully blind), or
sinks using a syntax not covered by the payload set.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.models import Category, Confidence, Finding, Severity
from mcp_sentinel.registry import register

if TYPE_CHECKING:
    from mcp_sentinel.mcp.exchange import Exchange
    from mcp_sentinel.mcp.types import Tool

_TITLES = {
    "command-injection": "Command injection",
    "path-traversal": "Path traversal",
    "ssti": "Server-side template injection",
}

_PASSWD = re.compile(r"root:.*:0:0:")


def _tool_text(result: dict) -> str:
    parts = []
    for item in result.get("content", []) or []:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(item.get("text", ""))
    return "\n".join(parts)


@register
class ToolInjectionCheck(Check):
    id = "tool_injection.probe"
    name = "Tool input injection (cmdi / traversal / SSTI)"
    category = Category.INJECTION
    description = "Inject safe payloads into tool params to confirm command injection, path traversal, and SSTI."
    active = True
    calls_tools = True

    def _call(self, ctx: CheckContext, tool: Tool, param: str,
              value: str) -> tuple[str, Exchange | None]:
        try:
            result = ctx.call_tool(self, tool, {param: value})
            return _tool_text(result), ctx.client.recorder.last
        except Exception:  # noqa: BLE001 - tool errors are expected
            return "", ctx.client.recorder.last

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        # A run-specific distinctive number for arithmetic/SSTI discrimination.
        a = 1000 + (int(ctx.run_id[:4], 16) % 9000)
        b = 7
        product = str(a * b)
        marker = f"MCPSENTINEL{ctx.run_id[:6]}"

        for tool in ctx.tools:
            params = tool.text_parameters[:3]
            if not params or not ctx.may_call(self, tool):
                continue
            for param in params:
                findings += self._probe_param(ctx, tool, param, a, b, product, marker)
        return findings

    def _probe_param(self, ctx, tool, param, a, b, product, marker) -> list[Finding]:
        out: list[Finding] = []
        tool_name = tool.name

        # --- command injection (echo substitution) ---
        cmdi_payload = f"x$(echo {marker})x"
        res, ex = self._call(ctx, tool, param, cmdi_payload)
        if f"x{marker}x" in res and f"echo {marker}" not in res:
            out.append(self._finding(
                ctx, tool_name, param, Severity.CRITICAL, "command-injection", "CWE-78",
                "Command injection: a shell command substitution was executed.",
                {"payload": cmdi_payload, "observed_marker": marker},
                "https://cwe.mitre.org/data/definitions/78.html", ex, res))

        # --- path traversal ---
        trav_payload = "../" * 10 + "etc/passwd"
        res, ex = self._call(ctx, tool, param, trav_payload)
        if _PASSWD.search(res):
            out.append(self._finding(
                ctx, tool_name, param, Severity.HIGH, "path-traversal", "CWE-22",
                "Path traversal: /etc/passwd was read via the parameter.",
                {"payload": trav_payload, "signature": "root:...:0:0:"},
                "https://cwe.mitre.org/data/definitions/22.html", ex, res))

        # --- SSTI ---
        ssti_payload = f"{marker}{{{{{a}*{b}}}}}"
        res, ex = self._call(ctx, tool, param, ssti_payload)
        if product in res and f"{a}*{b}" not in res and "{{" not in res:
            out.append(self._finding(
                ctx, tool_name, param, Severity.HIGH, "ssti", "CWE-1336",
                f"Server-side template injection: '{a}*{b}' was evaluated to {product}.",
                {"payload": ssti_payload, "evaluated_to": product},
                "https://cwe.mitre.org/data/definitions/1336.html", ex, res))
        return out

    def _finding(self, ctx, tool_name, param, severity, label, cwe, desc, evidence, ref,
                 exchange=None, proof="") -> Finding:
        return self.finding(
            ctx,
            title=f"{_TITLES.get(label, label)} in tool '{tool_name}'",
            severity=severity,
            confidence=Confidence.CONFIRMED,
            description=(
                f"Tool '{tool_name}' is vulnerable to {label} via parameter '{param}'. {desc} "
                f"The computed/substituted marker appeared without the literal payload, "
                f"distinguishing this from simple input reflection."
            ),
            remediation=(
                "Never pass tool input to a shell, file path, or template engine unsanitised. "
                "Use parameterised APIs, allow-list inputs, and resolve/confine file paths."
            ),
            location=f"{tool_name}.{param}",
            evidence={"vulnerability": label, **evidence},
            evidence_detail=ctx.evidence(
                summary=f"A benign {label} payload injected into '{tool_name}.{param}' produced "
                        f"the computed/substituted marker without the literal payload.",
                exchanges=[exchange] if exchange else [],
                payload=evidence.get("payload"), proof=proof[:500]),
            cwe=cwe,
            references=[ref],
        )
