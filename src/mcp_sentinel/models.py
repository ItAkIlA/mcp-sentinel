"""Core data models for MCP Sentinel.

Everything the framework produces or consumes is validated through these
Pydantic models: scan targets, individual findings, and aggregated results.
Keeping them in one place gives the CLI, checks, and reporters a single,
typed contract.
"""

from __future__ import annotations

import enum
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator


class Severity(str, enum.Enum):
    """Finding severity, ordered from informational to critical."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    # NOTE: this is a ``str`` enum, so ``str`` already supplies lexical
    # comparison operators. We override all four to compare by severity rank,
    # otherwise ``Severity.CRITICAL > Severity.HIGH`` would compare the strings
    # "critical" > "high" (False).
    def __lt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank < other.rank
        return NotImplemented

    def __le__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank <= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank > other.rank
        return NotImplemented

    def __ge__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank >= other.rank
        return NotImplemented


class Confidence(str, enum.Enum):
    """How strongly the evidence supports the finding.

    ``CONFIRMED`` is reserved for active checks that observed the vulnerable
    behaviour directly (e.g. an out-of-band SSRF callback actually fired).
    """

    TENTATIVE = "tentative"
    FIRM = "firm"
    CONFIRMED = "confirmed"


class Category(str, enum.Enum):
    """High-level classification aligned with the project's threat model."""

    DISCOVERY = "discovery"
    TOOL_POISONING = "tool_poisoning"
    PROMPT_INJECTION = "prompt_injection"
    EXCESSIVE_PERMISSIONS = "excessive_permissions"
    SENSITIVE_DATA = "sensitive_data_exposure"
    SSRF = "ssrf"
    AUTH = "authentication_authorization"
    TRANSPORT = "transport_security"
    INJECTION = "input_injection"


class Transport(str, enum.Enum):
    HTTP = "http"
    STDIO = "stdio"


class OAuthConfig(BaseModel):
    """OAuth 2.1 client-credentials settings for an HTTP target.

    When present, the client obtains a bearer token from ``token_url`` using
    the client-credentials grant and uses it for MCP requests.
    """

    token_url: str = Field(..., description="OAuth token endpoint URL.")
    client_id: str
    client_secret: str
    scope: str | None = None
    audience: str | None = None


class Target(BaseModel):
    """A single MCP server to assess.

    ``authorized`` must be explicitly set to ``True`` for any active test to
    run against this target. This is the framework's primary safety gate and
    is enforced by the engine, not merely documented.
    """

    name: str = Field(..., description="Human-readable label for the target.")
    transport: Transport = Transport.HTTP

    # HTTP transport
    url: str | None = Field(None, description="Base URL of the MCP endpoint (http transport).")

    # stdio transport
    command: list[str] | None = Field(
        None, description="Command + args to launch a local MCP server (stdio transport)."
    )

    auth_token: str | None = Field(
        None, description="Static bearer token sent to the server, if any (http transport)."
    )
    oauth: OAuthConfig | None = Field(
        None, description="OAuth 2.1 client-credentials settings (http transport)."
    )
    oob_url: str | None = Field(
        None,
        description=(
            "External out-of-band collaborator base URL (e.g. interactsh / Burp "
            "Collaborator). When set, the SSRF check sends token-tagged payloads here "
            "for remote targets; confirmation is verified manually on the collaborator."
        ),
    )
    headers: dict[str, str] = Field(default_factory=dict)

    authorized: bool = Field(
        False,
        description="Operator attestation that active testing of this target is authorized.",
    )
    notes: str | None = None

    @model_validator(mode="after")
    def _check_transport_fields(self) -> Target:
        if self.transport == Transport.HTTP and not self.url:
            raise ValueError("http transport requires 'url'")
        if self.transport == Transport.STDIO and not self.command:
            raise ValueError("stdio transport requires 'command'")
        return self


class Finding(BaseModel):
    """A single security observation produced by a check."""

    check_id: str
    title: str
    severity: Severity
    confidence: Confidence
    category: Category
    target: str
    description: str
    remediation: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    references: list[str] = Field(default_factory=list)
    cwe: str | None = None
    # Where in the server the issue was found (tool name, resource uri, ...).
    location: str | None = None

    @field_validator("evidence")
    @classmethod
    def _sanitize_evidence(cls, v: dict[str, Any]) -> dict[str, Any]:
        """Redact secrets and bound the size of every evidence value.

        Applied recursively to all strings at any depth so that no check can
        accidentally leak a live credential into a finding/report, and no blob
        can grow unbounded. This is a defence-in-depth choke point: individual
        checks need not remember to redact.
        """
        from mcp_sentinel.payloads.secrets import redact_secrets_in_text

        def _clean(value: Any) -> Any:
            if isinstance(value, str):
                redacted = redact_secrets_in_text(value)
                if len(redacted) > 4000:
                    redacted = redacted[:4000] + "...<truncated>"
                return redacted
            if isinstance(value, dict):
                return {k: _clean(val) for k, val in value.items()}
            if isinstance(value, list):
                return [_clean(item) for item in value]
            return value

        return {key: _clean(val) for key, val in v.items()}


class CheckResult(BaseModel):
    """Outcome of running a single check against a single target."""

    check_id: str
    target: str
    started_at: datetime
    finished_at: datetime
    findings: list[Finding] = Field(default_factory=list)
    error: str | None = None
    skipped_reason: str | None = None

    @property
    def duration_seconds(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()


class ScanResult(BaseModel):
    """Aggregated result of a full scan run."""

    tool: str = "mcp-sentinel"
    version: str
    target: Target
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    check_results: list[CheckResult] = Field(default_factory=list)

    @property
    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        for cr in self.check_results:
            out.extend(cr.findings)
        return out

    def findings_by_severity(self) -> dict[Severity, list[Finding]]:
        buckets: dict[Severity, list[Finding]] = {s: [] for s in Severity}
        for f in self.findings:
            buckets[f.severity].append(f)
        return buckets

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    @property
    def highest_severity(self) -> Severity | None:
        sev = [f.severity for f in self.findings]
        return max(sev) if sev else None

    @property
    def errors(self) -> list[str]:
        return [f"{cr.check_id}: {cr.error}" for cr in self.check_results if cr.error]
