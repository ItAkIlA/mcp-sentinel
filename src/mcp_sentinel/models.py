"""Core data models for MCP Sentinel.

Everything the framework produces or consumes is validated through these
Pydantic models: scan targets, individual findings, and aggregated results.
Keeping them in one place gives the CLI, checks, and reporters a single,
typed contract.
"""

from __future__ import annotations

import enum
import re
import urllib.parse
from collections import Counter
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from mcp_sentinel.mcp.exchange import Exchange

REDACTED = "***REDACTED***"

# Header, query-parameter, flag and environment names that carry a credential.
_CREDENTIAL_NAME = re.compile(
    r"token|secret|passw|pwd|key|auth|credential|cookie|session|signature|^sig$", re.IGNORECASE
)
# Shorter values are not usable as credentials, and replacing them in free
# text would only garble the report.
_MIN_CREDENTIAL_LENGTH = 4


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

    @field_serializer("client_secret")
    def _mask_client_secret(self, _v: str) -> str:
        return REDACTED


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
    allow_active_tools: list[str] = Field(
        default_factory=list,
        description=(
            "Exact names of the tools active checks may call. Empty means none: "
            "``authorized`` alone never lets a tool be called."
        ),
    )
    notes: str | None = None

    @model_validator(mode="after")
    def _check_transport_fields(self) -> Target:
        if self.transport == Transport.HTTP and not self.url:
            raise ValueError("http transport requires 'url'")
        if self.transport == Transport.STDIO and not self.command:
            raise ValueError("stdio transport requires 'command'")
        return self

    # Credentials stay readable on the object (the client needs them) but are
    # masked whenever a target is serialized.
    @field_serializer("auth_token")
    def _mask_auth_token(self, v: str | None) -> str | None:
        return REDACTED if v else v

    @field_serializer("headers")
    def _mask_headers(self, v: dict[str, str]) -> dict[str, str]:
        return dict.fromkeys(v, REDACTED)

    def credential_values(self) -> list[str]:
        """Every operator credential configured on this target, longest first."""
        found: set[str] = set()
        if self.auth_token:
            found.add(self.auth_token)
        if self.oauth:
            found.add(self.oauth.client_secret)
        for name, value in self.headers.items():
            if _CREDENTIAL_NAME.search(name):
                # "Bearer abc": the bare credential matters on its own too.
                found.update((value, value.split(" ", 1)[-1]))
        for url in (self.url, self.oob_url, self.oauth.token_url if self.oauth else None):
            found.update(_url_credentials(url or ""))
        found.update(_command_credentials(self.command or []))
        return sorted((v for v in found if len(v) >= _MIN_CREDENTIAL_LENGTH),
                      key=len, reverse=True)


def _url_credentials(url: str) -> set[str]:
    """Password and credential-like query values, as written and decoded."""
    try:
        parts = urllib.parse.urlsplit(url)
        raw = {parts.password or ""}
    except ValueError:
        return set()
    for pair in parts.query.split("&"):
        name, _, value = pair.partition("=")
        if _CREDENTIAL_NAME.search(name):
            raw.add(value)
    return raw | {urllib.parse.unquote_plus(v) for v in raw}


def _command_credentials(command: list[str]) -> set[str]:
    """Values of ``--token X``, ``--token=X`` and ``API_KEY=X`` arguments."""
    found: set[str] = set()
    for i, arg in enumerate(command):
        name, eq, value = arg.partition("=")
        if not _CREDENTIAL_NAME.search(name):
            continue
        if eq:
            found.add(value)
        elif arg.startswith("-") and i + 1 < len(command):
            found.add(command[i + 1])
    return found


def _scrub(value: Any, credentials: list[str]) -> Any:
    """Replace every credential in every string of ``value``, at any depth."""
    if isinstance(value, str):
        for credential in credentials:
            value = value.replace(credential, REDACTED)
        return value
    if isinstance(value, dict):
        return {_scrub(k, credentials): _scrub(v, credentials) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v, credentials) for v in value]
    return value


def _redact_secrets_deep(value: Any, limit: int | None = None) -> Any:
    """Recursively mask known secret patterns in every string of ``value``."""
    from mcp_sentinel.payloads.secrets import redact_secrets_in_text

    if isinstance(value, str):
        redacted = redact_secrets_in_text(value)
        if limit and len(redacted) > limit:
            redacted = redacted[:limit] + "...<truncated>"
        return redacted
    if isinstance(value, dict):
        return {k: _redact_secrets_deep(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_secrets_deep(v, limit) for v in value]
    return value


def _deep_redact(value: Any, credentials: list[str]) -> Any:
    """Remove operator credentials, then mask known secret patterns."""
    return _redact_secrets_deep(_scrub(value, credentials))


class Evidence(BaseModel):
    """The concrete, redacted proof behind a finding.

    ``payload`` is what the scanner sent that triggered the finding (active
    checks), ``proof`` is the exact response text/field that demonstrates it,
    and ``exchanges`` are redacted snapshots of the JSON-RPC exchange(s) it came
    from, referenced by ``exchange_ids``. A reader can replay the payload and
    see the same proof, which is what makes a verdict checkable. ``proof`` is
    left ``None`` when the finding is not directly observed (e.g. out-of-band
    SSRF verified on a collaborator), keeping the confidence level honest.
    """

    summary: str
    payload: Any = None
    proof: str | None = None
    exchange_ids: list[str] = Field(default_factory=list)
    exchanges: list[dict[str, Any]] = Field(default_factory=list)

    @model_validator(mode="after")
    def _mask_secrets(self) -> Evidence:
        # Defence in depth: no known-secret pattern survives into a finding even
        # if a check builds Evidence directly. Operator-credential scrubbing
        # needs the target and happens in build_evidence() / redacted().
        self.payload = _redact_secrets_deep(self.payload)
        if self.proof is not None:
            self.proof = _redact_secrets_deep(self.proof)
        self.exchanges = _redact_secrets_deep(self.exchanges)
        return self


def build_evidence(
    target: Target,
    exchanges: Sequence[Exchange],
    *,
    summary: str,
    payload: Any = None,
    proof: str | None = None,
) -> Evidence:
    """Build evidence bound to ``exchanges``, redacted from the start."""
    credentials = target.credential_values()
    return Evidence(
        summary=summary,
        payload=_deep_redact(payload, credentials),
        proof=_deep_redact(proof, credentials) if proof is not None else None,
        exchange_ids=[ex.id for ex in exchanges],
        exchanges=[_deep_redact(ex.model_dump(mode="json"), credentials) for ex in exchanges],
    )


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
    evidence_detail: Evidence | None = None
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
        return _redact_secrets_deep(v, limit=4000)


class CallStatus(str, enum.Enum):
    SENT = "sent"
    PLANNED = "planned"  # dry run: would have been sent
    REFUSED = "refused"


class Refusal(str, enum.Enum):
    """Why a tool was not called."""

    NOT_AUTHORIZED = "not-authorized"
    SIDE_EFFECT = "side-effect"
    RUNS_COMMANDS = "runs-commands"
    NOT_ALLOWED = "not-allowed"

    @property
    def explanation(self) -> str:
        if self is Refusal.NOT_AUTHORIZED:
            return "target not authorized"
        if self is Refusal.NOT_ALLOWED:
            return "not named with --allow-active-tool"
        return "refused by the safety filter"


class ToolCall(BaseModel):
    """One entry of the call trace: a tool call sent or planned, or a tool refused.

    A sent call is recorded before the request leaves, so the trace also holds
    the calls that failed. ``exchange_id`` is None if nothing reached the wire.
    """

    model_config = ConfigDict(validate_assignment=True)

    check_id: str
    tool: str
    status: CallStatus
    at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    arguments: dict[str, Any] = Field(default_factory=dict)
    refusal: Refusal | None = None
    exchange_id: str | None = None
    error: str | None = None

    @field_validator("arguments", "error")
    @classmethod
    def _sanitize(cls, v: Any) -> Any:
        return _redact_secrets_deep(v, limit=4000)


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
    tool_calls: list[ToolCall] = Field(default_factory=list)
    dry_run: bool = Field(False, description="True if no active request was sent.")

    def redacted(self) -> ScanResult:
        """Copy with the operator's credentials removed; every output uses this.

        Masking the credential fields is not enough: the target name defaults
        to its URL or command, and a server can echo a credential back into a
        finding or an error. Only free-text fields are touched, so ids and
        severities stay intact whatever the credential looks like.
        """
        credentials = self.target.credential_values()

        def clean_ev(ev: Evidence | None) -> Evidence | None:
            return Evidence(**_scrub(ev.model_dump(mode="json"), credentials)) if ev else None

        def clean(model: Any, *fields: str, **changes: Any) -> Any:
            scrubbed = {f: _scrub(getattr(model, f), credentials) for f in fields}
            return model.model_copy(update={**scrubbed, **changes})

        target = self.target
        oauth = clean(target.oauth, "token_url") if target.oauth else None
        return clean(
            self,
            target=clean(target, "name", "url", "command", "oob_url", "notes", oauth=oauth),
            check_results=[
                clean(cr, "target", "error", findings=[
                    clean(f, "title", "target", "description", "location", "evidence",
                          evidence_detail=clean_ev(f.evidence_detail))
                    for f in cr.findings
                ])
                for cr in self.check_results
            ],
            tool_calls=[clean(c, "tool", "arguments", "error") for c in self.tool_calls],
        )

    @property
    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        for cr in self.check_results:
            out.extend(cr.findings)
        return out

    def calls_per_tool(self) -> dict[str, int]:
        """How many calls each tool got from the active checks (or would get)."""
        return dict(Counter(c.tool for c in self.tool_calls
                            if c.status is not CallStatus.REFUSED))

    def tools_not_called(self) -> dict[str, str]:
        """Tools an active check had a use for but none could call, and why."""
        called = self.calls_per_tool()
        why: dict[str, str] = {}
        for c in self.tool_calls:
            if c.refusal is None or c.tool in called:
                continue
            # Several checks may refuse one tool: keep the reason the operator can act on.
            if c.tool not in why or c.refusal is Refusal.NOT_ALLOWED:
                why[c.tool] = c.refusal.explanation
        return why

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
