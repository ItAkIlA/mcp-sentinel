"""Scan orchestration.

The engine owns the lifecycle of a scan:

1. Build a transport client for the target and perform the MCP handshake.
2. Enumerate tools / resources / prompts once (read-only) into a shared
   :class:`CheckContext`.
3. Run each selected check, gating active checks behind target authorization.
   Tool calls are gated once more, tool by tool, in ``CheckContext.call_tool``.
4. Collect per-check timing, errors, and findings into a :class:`ScanResult`.

Enumeration failures are fatal (nothing else can run); individual check
failures are captured and isolated so one broken check cannot abort a scan.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from mcp_sentinel import __version__
from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.logging import get_logger
from mcp_sentinel.mcp.client import HTTPClient, StdioClient
from mcp_sentinel.mcp.types import MCPError
from mcp_sentinel.models import CallStatus, CheckResult, Refusal, ScanResult, Target, Transport

log = get_logger("engine")


def build_client(target: Target, timeout: float = 15.0, min_interval: float = 0.0):
    if target.transport == Transport.HTTP:
        return HTTPClient(
            url=target.url or "",
            auth_token=target.auth_token,
            headers=target.headers,
            timeout=timeout,
            oauth=target.oauth,
            min_interval=min_interval,
        )
    return StdioClient(command=target.command or [], timeout=timeout)


def _nothing_called(ctx: CheckContext, check: Check) -> str | None:
    """Explain a check that had tools to test but was not allowed to call any.

    Without this the report would show the check as run and clean.
    """
    trace = [c for c in ctx.tool_calls if c.check_id == check.id]
    if not trace or any(c.status is not CallStatus.REFUSED for c in trace):
        return None
    waiting = sum(c.refusal is Refusal.NOT_ALLOWED for c in trace)
    parts = []
    if waiting:
        parts.append(f"{waiting} not named with --allow-active-tool")
    if waiting < len(trace):
        parts.append(f"{len(trace) - waiting} refused by the safety filter")
    return f"no tool called: {', '.join(parts)}"


class Engine:
    def __init__(self, checks: list[Check], timeout: float = 15.0,
                 request_delay: float = 0.0) -> None:
        self.checks = checks
        self.timeout = timeout
        # Minimum seconds between requests (politeness when scanning real targets).
        self.request_delay = request_delay

    def _enumerate(self, ctx: CheckContext) -> None:
        client = ctx.client
        ctx.server_info = client.initialize()
        log.info("connected to '%s' v%s", ctx.server_info.name, ctx.server_info.version)
        for label, fn, attr in (
            ("tools", client.list_tools, "tools"),
            ("resources", client.list_resources, "resources"),
            ("prompts", client.list_prompts, "prompts"),
        ):
            try:
                setattr(ctx, attr, fn())
            except MCPError as e:
                log.debug("%s enumeration not supported: %s", label, e)
                setattr(ctx, attr, [])

    def scan(self, target: Target) -> ScanResult:
        result = ScanResult(version=__version__, target=target)
        run_id = uuid.uuid4().hex[:12]
        client = build_client(target, timeout=self.timeout, min_interval=self.request_delay)
        ctx = CheckContext(target=target, client=client, run_id=run_id)

        try:
            try:
                self._enumerate(ctx)
            except MCPError as e:
                # Record a synthetic failed result so the report explains why
                # nothing ran, then return.
                now = datetime.now(UTC)
                result.check_results.append(
                    CheckResult(
                        check_id="engine.connect",
                        target=target.name,
                        started_at=now,
                        finished_at=now,
                        error=f"could not connect / handshake: {e}",
                    )
                )
                result.finished_at = now
                return result
            except Exception as e:  # safety net: a hostile server must not crash us
                now = datetime.now(UTC)
                result.check_results.append(
                    CheckResult(
                        check_id="engine.connect",
                        target=target.name,
                        started_at=now,
                        finished_at=now,
                        error=f"enumeration failed ({type(e).__name__}): {e}",
                    )
                )
                result.finished_at = now
                return result

            if not target.authorized and any(c.active for c in self.checks):
                log.warning(
                    "target '%s' is NOT marked authorized: active checks will be skipped",
                    result.redacted().target.name,
                )
            unknown = sorted(set(target.allow_active_tools) - {t.name for t in ctx.tools})
            if unknown:
                log.warning("allowed but not offered by the server (names must match exactly): %s",
                            ", ".join(unknown))

            for check in self.checks:
                started = datetime.now(UTC)
                cr = CheckResult(
                    check_id=check.id, target=target.name, started_at=started, finished_at=started
                )
                if check.active and not ctx.allow_active:
                    cr.skipped_reason = "active check skipped: target not authorized"
                    cr.finished_at = datetime.now(UTC)
                    result.check_results.append(cr)
                    log.info("skip %s (needs authorization)", check.id)
                    continue
                try:
                    log.info("run  %s", check.id)
                    cr.findings = check.run(ctx)
                    cr.skipped_reason = _nothing_called(ctx, check)
                except Exception as e:  # isolate check failures
                    cr.error = f"{type(e).__name__}: {e}"
                    log.error("check %s failed: %s", check.id, e)
                cr.finished_at = datetime.now(UTC)
                result.check_results.append(cr)
        finally:
            client.close()

        result.tool_calls = ctx.tool_calls
        result.finished_at = datetime.now(UTC)
        return result
