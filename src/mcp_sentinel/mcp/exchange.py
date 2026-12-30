"""Record of the JSON-RPC exchanges made during a scan.

An :class:`Exchange` is one request as sent and the raw reply it received,
captured by the transport itself so it cannot drift from what happened.

Header values are hidden at capture time unless they are known protocol
metadata: which headers were present matters as evidence (was a token sent?),
their secret values never do. Request params and response bodies are kept raw
here, because checks need the real text; they may contain secrets, so an
exchange must be redacted before it leaves the process.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from mcp_sentinel.models import Transport

HIDDEN_HEADER = "<hidden>"

# Bounds memory use against a hostile server; callers still get the full body.
MAX_BODY_CHARS = 64 * 1024

# Everything else (Authorization, session id, operator headers) is hidden.
_PUBLIC_HEADERS = {"accept", "content-type", "mcp-protocol-version", "origin"}


class Exchange(BaseModel):
    """One JSON-RPC request and the raw response to it."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(..., description="Unique within a scan, e.g. 'ex-12'.")
    transport: Transport
    request: dict[str, Any] = Field(..., description="Full JSON-RPC message, as sent.")
    request_headers: dict[str, str] = Field(
        default_factory=dict, description="HTTP headers, non-protocol values hidden.")
    started_at: datetime
    duration_ms: float
    http_status: int | None = Field(None, description="None for stdio, or if no reply arrived.")
    response_body: str | None = Field(
        None, repr=False, description="Raw reply text; None if no reply arrived.")
    response_truncated: bool = False
    error: str | None = Field(
        None, description="Transport failure (timeout, refused, ...) that prevented a reply.")

    @property
    def method(self) -> str:
        return str(self.request.get("method", ""))

    @property
    def params(self) -> dict[str, Any]:
        return self.request.get("params") or {}


class ExchangeRecorder:
    """Ordered log of exchanges. Share one between clients to keep ids unique."""

    def __init__(self) -> None:
        self.exchanges: list[Exchange] = []

    @property
    def last(self) -> Exchange | None:
        return self.exchanges[-1] if self.exchanges else None

    def last_matching(self, method: str | None = None,
                      needle: str | None = None) -> Exchange | None:
        """Most recent exchange matching ``method`` and containing ``needle``.

        ``needle`` is searched in the request message and the response body, so
        a check can pin the exact exchange that carried its payload or proof.
        """
        for ex in reversed(self.exchanges):
            if method is not None and ex.method != method:
                continue
            if needle is not None and needle not in json.dumps(ex.request) \
                    and needle not in (ex.response_body or ""):
                continue
            return ex
        return None

    def record(
        self,
        *,
        transport: Transport,
        request: dict[str, Any],
        started_at: datetime,
        duration_ms: float,
        headers: dict[str, str] | None = None,
        http_status: int | None = None,
        body: str | None = None,
        error: str | None = None,
    ) -> Exchange:
        exchange = Exchange(
            id=f"ex-{len(self.exchanges) + 1}",
            transport=transport,
            request=request,
            request_headers={
                name: value if name.lower() in _PUBLIC_HEADERS else HIDDEN_HEADER
                for name, value in (headers or {}).items()
            },
            started_at=started_at,
            duration_ms=round(duration_ms, 1),
            http_status=http_status,
            response_body=body[:MAX_BODY_CHARS] if body is not None else None,
            response_truncated=body is not None and len(body) > MAX_BODY_CHARS,
            error=error,
        )
        self.exchanges.append(exchange)
        return exchange
