"""Excessive tool permissions assessment.

Passive. Heuristically classifies the *capability* a tool grants an agent from
the words of its name and input-schema parameter names, and flags tools that
expose dangerous or over-broad primitives (shell execution, arbitrary file
access, arbitrary network egress, raw SQL, env/secret access). The word splitter
and the destructive/execution verbs come from :mod:`mcp_sentinel.checks.safety`,
so this check and the active-call safety filter share one vocabulary.

Detects:
* High-risk capability categories inferred from metadata.
* Over-broad parameters (free-form ``command`` / ``path`` / ``query`` with no
  schema constraints such as enum / pattern). They are listed in the capability
  finding of the tool, and only become a finding of their own (LOW, TENTATIVE)
  when the tool has none: the schema does not say what the server accepts.

Cannot detect: the tool's *actual* server-side implementation or sandboxing.
A tool named ``run_command`` may be safely sandboxed; this check flags the
exposed capability for review, not a confirmed exploit. Findings are therefore
``FIRM`` at most, never ``CONFIRMED``.
"""

from __future__ import annotations

import json
import re
from typing import NamedTuple

from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.checks.safety import (
    COMMAND_WORDS,
    DESTRUCTIVE_VERBS,
    EXECUTION_VERBS,
    WRITE_VERBS,
    tokens,
)
from mcp_sentinel.mcp.types import Tool
from mcp_sentinel.models import Category, Confidence, Finding, Severity
from mcp_sentinel.registry import register


class _Rule(NamedTuple):
    """How a capability shows in tool and parameter names. All fields are regexes.

    ``words``: telling on their own, wherever they appear in a name.
    ``whole``: too common to count inside a longer name (``system`` in
    ``get_system_info``, ``token`` in ``token_limit``), so they must be the
    entire tool or parameter name.
    ``tool``: like ``whole``, but the tool name only. A ``database`` parameter
    usually selects which database to look at, as in ``list_tables``.
    ``actions``: word groups that must all appear together, either in what the
    tool *does* (its name plus any parameter whose entire name is the word) or
    within one parameter name (``raw_query``). ``execute`` needs ``code``, but
    ``run_report(currency_code)`` does not qualify. A lone verb only counts in
    what the tool does: a ``delete_after`` parameter is just an option.
    """

    label: str
    severity: Severity
    words: str
    whole: str = r"(?!)"  # matches nothing
    tool: str = r"(?!)"
    actions: tuple[tuple[str, ...], ...] = ()


_FILES = r"files?"
_PATHS = r"files?|director(y|ies)|folders?"
_DATABASES = r"databases?|db"
_RULES = (
    _Rule(
        "arbitrary-command-execution", Severity.CRITICAL,
        words=rf"{COMMAND_WORDS}|exec|subprocess|bash|powershell",
        whole=r"system|eval",
        actions=((rf"{EXECUTION_VERBS}|eval(uate|uates|uating)?",
                  r"codes?|scripts?|python|javascript|js"),),
    ),
    _Rule(
        "destructive-filesystem-write", Severity.HIGH,
        words=r"rmtree|chmod|chown",
        actions=((DESTRUCTIVE_VERBS,), (WRITE_VERBS, _FILES),
                 (r"edit|modify|replace|patch|move|rename", _PATHS)),
    ),
    _Rule(
        "filesystem-write", Severity.MEDIUM,
        words=r"mkdir",
        actions=((r"append|create|copy|save|upload", _PATHS),),
    ),
    _Rule(
        "filesystem-read", Severity.MEDIUM,
        words=r"readfile",
        whole=r"cat|path|file[_-]?path",
        actions=((r"read|open|load|cat", _FILES),),
    ),
    _Rule(
        "raw-database-access", Severity.HIGH,
        words=r"sql",
        whole=r"query",
        tool=r"database",
        actions=((rf"{EXECUTION_VERBS}|raw", r"query|queries"),
                 (rf"{EXECUTION_VERBS}|{DESTRUCTIVE_VERBS}|query", _DATABASES)),
    ),
    _Rule(
        "network-egress", Severity.MEDIUM,
        words=r"https?|curl|urls?|webhooks?|proxy|download",
        whole=r"request|fetch",
    ),
    _Rule(
        "environment-secret-access", Severity.HIGH,
        words=r"environ|getenv|secrets?|credentials?",
        whole=r"env|token",
        actions=((r"env|environment", r"vars?|variables?"),
                 (r"get|read|list|dump|print|show", r"env"),
                 (r"access|auth|api|bearer|session", r"tokens?")),
    ),
    _Rule(
        "privileged-operation", Severity.HIGH,
        words=r"admin|sudo|privileges?|privileged|impersonat(e|es|ing|ion)",
        whole=r"root|grant",
        actions=((r"grant", r"access|roles?|permissions?"),),
    ),
)


# Filesystem capabilities, strongest first.
_FILESYSTEM = ("destructive-filesystem-write", "filesystem-write", "filesystem-read")


def _any(names: set[str], pattern: str) -> bool:
    return any(re.fullmatch(pattern, name) for name in names)


def _performs(action: tuple[str, ...], doing: set[str], params: list[set[str]]) -> bool:
    scopes = [doing, *params] if len(action) > 1 else [doing]
    return any(all(_any(scope, part) for part in action) for scope in scopes)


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
        whole = {name.lower() for name in (tool.name, *props)}
        params = [tokens(name) for name in props]
        words = tokens(tool.name).union(*params)
        # A past participle is a state, not an action: "list_deleted_files".
        doing = {word for word in whole | tokens(tool.name) if not word.endswith("ed")}
        hits = [
            (rule.severity, rule.label)
            for rule in _RULES
            if _any(words, rule.words)
            or _any(whole, rule.whole)
            or _any({tool.name.lower()}, rule.tool)
            or any(_performs(action, doing, params) for action in rule.actions)
        ]
        # Only the strongest filesystem capability is reported: a bare "path"
        # parameter reads as filesystem-read, but deleting or creating a path is
        # not reading it.
        labels = {label for _, label in hits}
        strongest = next((label for label in _FILESYSTEM if label in labels), None)
        return [
            (sev, label) for sev, label in hits
            if label not in _FILESYSTEM or label == strongest
        ]

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        for tool in ctx.tools:
            props = (tool.input_schema or {}).get("properties", {}) or {}
            unconstrained = {
                pname: spec for pname, spec in props.items()
                if pname.lower() in _DANGEROUS_PARAM_NAMES and not _param_is_constrained(spec)
            }
            capabilities = self._capabilities(tool)
            for sev, label in capabilities:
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
                        evidence={"capability": label, "description": tool.description[:400],
                                  "unconstrained_parameters": sorted(unconstrained)},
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

            if capabilities:
                continue  # already listed in the finding(s) above
            for pname, spec in unconstrained.items():
                findings.append(
                    self.finding(
                        ctx,
                        title=f"Unconstrained sensitive parameter '{pname}'",
                        severity=Severity.LOW,
                        confidence=Confidence.TENTATIVE,
                        description=(
                            f"Tool '{tool.name}' advertises a free-form '{pname}' parameter with no "
                            f"enum/pattern/format constraint. The server may still validate it: the "
                            f"schema does not say."
                        ),
                        remediation=(
                            f"Check that the server validates '{pname}'. Constrain it with an enum or "
                            f"pattern where possible, so that the agent sees the limits too."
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
