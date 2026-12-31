"""Base classes shared by all security checks."""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Union

from mcp_sentinel.checks.safety import refusal
from mcp_sentinel.mcp.types import Prompt, Resource, ServerInfo, Tool
from mcp_sentinel.models import (
    CallStatus,
    Category,
    Evidence,
    Finding,
    Refusal,
    Target,
    ToolCall,
    build_evidence,
)

if TYPE_CHECKING:
    from mcp_sentinel.mcp.client import HTTPClient, StdioClient

MCPClientT = Union["HTTPClient", "StdioClient"]

# Passive metadata findings map to the enumeration call that surfaced them.
_SOURCE_METHOD = {
    "resource": "resources/read",
    "tool description": "tools/list",
    "prompt description": "prompts/list",
    "prompt": "prompts/list",
    "server instructions": "initialize",
}


class ToolCallRefused(RuntimeError):
    """A check tried to call a tool the safety rails do not let it call."""


@dataclass
class CheckContext:
    """Everything a check needs to assess a target.

    The engine connects once, performs read-only enumeration, and shares the
    result with every check through this context, so checks do not each pay
    the cost of re-enumerating the server.
    """

    target: Target
    client: MCPClientT
    run_id: str
    # Record the tool calls instead of sending them.
    dry_run: bool = False
    server_info: ServerInfo | None = None
    tools: list[Tool] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    prompts: list[Prompt] = field(default_factory=list)
    tool_calls: list[ToolCall] = field(default_factory=list)
    _resource_cache: dict[str, str] = field(default_factory=dict)

    @property
    def allow_active(self) -> bool:
        """Active (intrusive) checks may run only against authorized targets."""
        return bool(self.target.authorized)

    def _refusal(self, check: Check, tool: Tool) -> Refusal | None:
        if not self.allow_active and not self.dry_run:
            return Refusal.NOT_AUTHORIZED
        return refusal(tool, self.target.allow_active_tools,
                       avoid_execution=check.avoids_execution)

    def may_call(self, check: Check, tool: Tool) -> bool:
        """True if ``check`` may call ``tool``; a refusal goes to the call trace.

        Ask once per tool the check has a use for, so that the trace lists what
        was left untested and why.
        """
        reason = self._refusal(check, tool)
        if reason is not None:
            self.tool_calls.append(ToolCall(check_id=check.id, tool=tool.name,
                                            status=CallStatus.REFUSED, refusal=reason))
        return reason is None

    def call_tool(self, check: Check, tool: Tool, arguments: dict[str, Any]) -> dict[str, Any]:
        """Call a tool on behalf of an active check. The only way to do so.

        Applies the safety rails again, so a check that forgot :meth:`may_call`
        gets :class:`ToolCallRefused` instead of reaching the server. In a dry
        run the call is only recorded, and answered with an empty result.
        """
        if not self.may_call(check, tool):
            raise ToolCallRefused(f"{check.id} may not call '{tool.name}'")
        call = ToolCall(check_id=check.id, tool=tool.name, arguments=arguments,
                        status=CallStatus.PLANNED if self.dry_run else CallStatus.SENT)
        self.tool_calls.append(call)
        if self.dry_run:
            return {}
        exchanges = self.client.recorder.exchanges
        before = len(exchanges)
        try:
            return self.client.call_tool(tool.name, arguments)
        except Exception as e:
            call.error = str(e)
            raise
        finally:
            if len(exchanges) > before:
                call.exchange_id = exchanges[-1].id

    def resource_text(self, uri: str) -> str:
        """Read (and cache) the concatenated text contents of a resource.

        Read-only; shared across checks so a resource is fetched at most once
        per scan.
        """
        if uri in self._resource_cache:
            return self._resource_cache[uri]
        text = ""
        try:
            contents = self.client.read_resource(uri)
            parts = [c.get("text", "") for c in contents if isinstance(c, dict)]
            text = "\n".join(p for p in parts if p)
        except Exception:  # noqa: BLE001 - resource read failures are non-fatal
            text = ""
        self._resource_cache[uri] = text
        return text

    def evidence(self, *, summary: str, payload: Any = None, proof: str | None = None,
                 method: str | None = None, needle: str | None = None,
                 exchanges: list[Any] | None = None) -> Evidence:
        """Bind redacted evidence to recorded exchange(s).

        With no explicit ``exchanges``, the most recent recorded exchange that
        matches ``method``/``needle`` is used: the probe or enumeration call
        that produced the observation.
        """
        chosen = exchanges
        if chosen is None:
            match = self.client.recorder.last_matching(method, needle)
            chosen = [match] if match is not None else []
        return build_evidence(self.target, chosen, summary=summary, payload=payload, proof=proof)

    def source_evidence(self, source: str, location: str, *, summary: str,
                        proof: str | None = None) -> Evidence:
        """Evidence for a passive metadata finding, mapped to its enumeration call."""
        method = _SOURCE_METHOD.get(source)
        needle = location if method == "resources/read" else None
        return self.evidence(summary=summary, method=method, needle=needle, proof=proof)


class Check(abc.ABC):
    """Abstract base for a security check.

    Subclasses set the class attributes and implement :meth:`run`. A check is
    either *passive* (``active = False``: only inspects already-enumerated
    metadata and read-only data) or *active* (``active = True``: sends crafted
    inputs / extra requests, and therefore runs only against authorized
    targets). An active check calls tools through
    :meth:`CheckContext.call_tool` only, never through the client.
    """

    id: str
    name: str
    category: Category
    description: str
    active: bool = False
    # An active check either calls tools, which a dry run can list by running it,
    # or says here what else it sends, because a dry run does not run it.
    calls_tools: bool = False
    active_requests: str = ""
    # Set by a check that has no business calling command-running tools.
    avoids_execution: bool = False
    default_enabled: bool = True

    def helps_detect(self) -> str:
        """Short statement of what the check can and cannot detect.

        Surfaced by ``list-checks`` and used in docs; every check documents its
        limitations honestly.
        """
        return self.description

    @abc.abstractmethod
    def run(self, ctx: CheckContext) -> list[Finding]:
        """Run the check and return any findings (possibly empty)."""
        raise NotImplementedError

    # -- convenience finding factory -----------------------------------
    def finding(self, ctx: CheckContext, **kwargs) -> Finding:
        kwargs.setdefault("check_id", self.id)
        kwargs.setdefault("category", self.category)
        kwargs.setdefault("target", ctx.target.name)
        return Finding(**kwargs)
