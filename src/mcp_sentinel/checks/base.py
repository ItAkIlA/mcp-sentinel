"""Base classes shared by all security checks."""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Union

from mcp_sentinel.mcp.types import Prompt, Resource, ServerInfo, Tool
from mcp_sentinel.models import Category, Finding, Target

if TYPE_CHECKING:
    from mcp_sentinel.mcp.client import HTTPClient, StdioClient

MCPClientT = Union["HTTPClient", "StdioClient"]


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
    server_info: ServerInfo | None = None
    tools: list[Tool] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    prompts: list[Prompt] = field(default_factory=list)
    _resource_cache: dict[str, str] = field(default_factory=dict)

    @property
    def allow_active(self) -> bool:
        """Active (intrusive) checks may run only against authorized targets."""
        return bool(self.target.authorized)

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


class Check(abc.ABC):
    """Abstract base for a security check.

    Subclasses set the class attributes and implement :meth:`run`. A check is
    either *passive* (``active = False``: only inspects already-enumerated
    metadata and read-only data) or *active* (``active = True``: sends crafted
    inputs / extra requests, and therefore runs only against authorized
    targets).
    """

    id: str
    name: str
    category: Category
    description: str
    active: bool = False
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
