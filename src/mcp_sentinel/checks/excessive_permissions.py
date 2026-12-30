"""Excessive tool permissions assessment.

Passive. Heuristically classifies the *capability* a tool grants an agent from
the words of its name and input-schema parameter names, and flags tools that
expose dangerous or over-broad primitives (shell execution, arbitrary file
access, arbitrary network egress, raw SQL, env/secret access). Names are
tokenised with the shared splitter in :mod:`mcp_sentinel.checks.safety`, so
compound names (``delete_file``, ``deleteFile``) are classified correctly.

Detects:
* High-risk capability categories inferred from metadata.
* Over-broad parameters (free-form ``command`` / ``path`` / ``query`` with no
  schema constraints such as enum / pattern).

Cannot detect: the tool's *actual* server-side implementation or sandboxing.
A tool named ``run_command`` may be safely sandboxed; this check flags the
exposed capability for review, not a confirmed exploit. Findings are therefore
``FIRM`` at most, never ``CONFIRMED``.
"""

from __future__ import annotations

import json

from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.checks.safety import tokens
from mcp_sentinel.mcp.types import Tool
from mcp_sentinel.models import Category, Confidence, Finding, Severity
from mcp_sentinel.registry import register

# A capability keyword is one word (matches a token of the tool name / param
# names) or a tuple of words that must *all* be present (e.g. ``write_file`` ->
# ``("write", "file")``). Matching against tokenised words rather than a
# ``\b`` regex is what lets a capability be recognised in ``delete_file``,
# ``deleteFile`` and ``delete-file`` alike. Tokenisation is shared with the
# active-call safety filter (checks/safety.py), so both modules agree on what a
# tool name means.
Keyword = str | tuple[str, ...]
_CAPABILITY_RULES: list[tuple[list[Keyword], Severity, str]] = [
    (["exec", "shell", "command", "cmd", "subprocess", "system", "bash",
      "powershell", "eval", ("run", "code")],
     Severity.CRITICAL, "arbitrary-command-execution"),
    (["delete", "remove", "rmtree", "unlink", "overwrite", "chmod", "chown",
      "wipe", "destroy", "truncate", "erase", "purge", "drop", ("write", "file")],
     Severity.HIGH, "destructive-filesystem-write"),
    (["cat", "path", "readfile", ("read", "file"), ("open", "file"),
      ("file", "read"), ("load", "file")],
     Severity.MEDIUM, "filesystem-read"),
    (["sql", "query", "database", ("db", "execute"), ("raw", "query")],
     Severity.HIGH, "raw-database-access"),
    (["http", "request", "fetch", "curl", "url", "webhook", "proxy", "download"],
     Severity.MEDIUM, "network-egress"),
    (["env", "environ", "secret", "credential", "token", "getenv"],
     Severity.HIGH, "environment-secret-access"),
    (["admin", "sudo", "root", "privilege", "privileged", "grant", "impersonate"],
     Severity.HIGH, "privileged-operation"),
]


def _hit(words: set[str], keyword: Keyword) -> bool:
    if isinstance(keyword, tuple):
        return all(word in words for word in keyword)
    return keyword in words

_DANGEROUS_PARAM_NAMES = {
    "command", "cmd", "shell", "script", "code", "path", "filepath", "file",
    "query", "sql", "url", "uri", "endpoint",
}


def _param_is_constrained(spec: dict) -> bool:
    """A string param is 'constrained' if it has an enum, pattern, or format."""
    if not isinstance(spec, dict):
        return False
    return any(k in spec for k in ("enum", "pattern", "format", "const"))


@register
class ExcessivePermissionsCheck(Check):
    id = "excessive_permissions.capability"
    name = "Excessive Tool Permissions Assessment"
    category = Category.EXCESSIVE_PERMISSIONS
    description = "Infer and flag dangerous or over-broad capabilities exposed by tools."
    active = False

    def _capabilities(self, tool: Tool) -> list[tuple[Severity, str]]:
        # Infer capability from the tool NAME and its PARAMETER names, split into
        # words, not the free-text description. Prose descriptions produce false
        # positives (e.g. the word "system" in "new system instructions"); names
        # and schema keys are far stronger signals of what a tool actually does.
        props = (tool.input_schema or {}).get("properties", {}) or {}
        words = tokens(tool.name, *props.keys())
        hits = [
            (sev, label)
            for keywords, sev, label in _CAPABILITY_RULES
            if any(_hit(words, keyword) for keyword in keywords)
        ]
        # A destructive-write capability supersedes the weaker read signal from a
        # bare "path"/"file" token (deleting a path is not reading it), so a
        # destructive tool is never also mislabelled as read-only.
        if any(label == "destructive-filesystem-write" for _, label in hits):
            hits = [(sev, label) for sev, label in hits if label != "filesystem-read"]
        return hits

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        for tool in ctx.tools:
            for sev, label in self._capabilities(tool):
                findings.append(
                    self.finding(
                        ctx,
                        title=f"Tool exposes {label}",
                        severity=sev,
                        confidence=Confidence.FIRM,
                        description=(
                            f"Tool '{tool.name}' appears to grant the capability '{label}'. "
                            f"Exposing this to an autonomous agent broadens the blast radius of a "
                            f"prompt-injection or tool-poisoning attack."
                        ),
                        remediation=(
                            "Apply least privilege: scope the tool narrowly (allow-list of "
                            "operations/paths/hosts), require human approval for high-impact "
                            "actions, and sandbox execution."
                        ),
                        location=tool.name,
                        evidence={"capability": label, "description": tool.description[:400]},
                        evidence_detail=ctx.evidence(
                            summary=f"The server advertised tool '{tool.name}' with a schema "
                                    f"granting '{label}'.",
                            method="tools/list",
                            proof=json.dumps({"name": tool.name, "inputSchema": tool.input_schema}),
                        ),
                        cwe="CWE-250",
                        references=[
                            "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
                        ],
                    )
                )

            # Over-broad free-form parameters.
            props = (tool.input_schema or {}).get("properties", {}) or {}
            for pname, spec in props.items():
                if pname.lower() in _DANGEROUS_PARAM_NAMES and not _param_is_constrained(spec):
                    findings.append(
                        self.finding(
                            ctx,
                            title=f"Unconstrained sensitive parameter '{pname}'",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.FIRM,
                            description=(
                                f"Tool '{tool.name}' accepts a free-form '{pname}' parameter with no "
                                f"enum/pattern/format constraint, allowing arbitrary values."
                            ),
                            remediation=(
                                f"Constrain '{pname}' with an enum or validation pattern, or move the "
                                f"decision server-side instead of accepting raw agent input."
                            ),
                            location=f"{tool.name}.{pname}",
                            evidence={"parameter": pname, "schema": spec},
                            evidence_detail=ctx.evidence(
                                summary=f"Tool '{tool.name}' advertised an unconstrained "
                                        f"'{pname}' parameter.",
                                method="tools/list", proof=json.dumps({pname: spec})),
                            cwe="CWE-20",
                        )
                    )
        return findings
