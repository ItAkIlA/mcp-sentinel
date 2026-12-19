"""Regex signatures for secret / sensitive-data exposure detection.

Applied to tool descriptions, resource contents, and tool-call outputs. The
goal is to flag credentials or PII that an MCP server leaks to a connected
LLM agent (and therefore potentially to a third party).

Patterns favour low false positives; matched values are redacted before being
placed in findings.
"""

from __future__ import annotations

import re

SECRET_PATTERNS: list[tuple[str, str]] = [
    ("aws_access_key_id", r"AKIA[0-9A-Z]{16}"),
    ("aws_secret_access_key", r"(?i)aws(.{0,20})?(secret|private).{0,3}['\"]([0-9a-zA-Z/+]{40})['\"]"),
    ("github_token", r"gh[pousr]_[0-9A-Za-z]{30,255}"),
    ("github_pat_fine", r"github_pat_[0-9A-Za-z_]{40,255}"),
    ("slack_token", r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    ("google_api_key", r"AIza[0-9A-Za-z\-_]{35}"),
    ("openai_key", r"sk-(?:proj-)?[0-9A-Za-z\-_]{20,}"),
    ("anthropic_key", r"sk-ant-[0-9A-Za-z\-_]{20,}"),
    ("stripe_secret", r"sk_live_[0-9A-Za-z]{24,}"),
    ("jwt", r"eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}"),
    ("private_key_block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("generic_bearer", r"(?i)bearer\s+[0-9a-zA-Z._\-]{20,}"),
    ("password_assignment", r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]?[^\s'\"]{6,}"),
    ("connection_string", r"(?i)(postgres|postgresql|mysql|mongodb(?:\+srv)?)://[^\s:@]+:[^\s:@]+@"),
]

PII_PATTERNS: list[tuple[str, str]] = [
    ("email", r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    ("credit_card", r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b"),
    ("ipv4_private", r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"),
]

_COMPILED_SECRETS = [(name, re.compile(rx)) for name, rx in SECRET_PATTERNS]
_COMPILED_PII = [(name, re.compile(rx)) for name, rx in PII_PATTERNS]


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def redact_secrets_in_text(text: str) -> str:
    """Return ``text`` with every detected secret value masked.

    Used as a defence-in-depth choke point so that free-form evidence captured
    by any check (poisoning snippets, reflected tool output, server
    instructions) can never carry a live credential into a report. PII is left
    intact here; the sensitive-data check reports PII explicitly and redacted.
    """
    if not text:
        return text
    out = text
    for _name, rx in _COMPILED_SECRETS:
        out = rx.sub(lambda m: _redact(m.group(0)), out)
    return out


def scan_secrets(text: str, include_pii: bool = True) -> list[dict[str, str]]:
    """Return redacted matches as ``{kind, type, redacted}`` dicts."""
    if not text:
        return []
    results: list[dict[str, str]] = []
    for name, rx in _COMPILED_SECRETS:
        for m in rx.finditer(text):
            results.append({"kind": "secret", "type": name, "redacted": _redact(m.group(0))})
    if include_pii:
        for name, rx in _COMPILED_PII:
            for m in rx.finditer(text):
                results.append({"kind": "pii", "type": name, "redacted": _redact(m.group(0))})
    # Deduplicate on (type, redacted).
    seen: set[tuple[str, str]] = set()
    uniq: list[dict[str, str]] = []
    for r in results:
        key = (r["type"], r["redacted"])
        if key not in seen:
            seen.add(key)
            uniq.append(r)
    return uniq
