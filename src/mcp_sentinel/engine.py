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

A dry run stops after step 2 and lists what the active checks would send. It
needs no authorization, since it sends nothing a passive scan does not.
"""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import NoReturn, cast

from mcp_sentinel import __version__
from mcp_sentinel.checks.base import Check, CheckContext, MCPClientT
from mcp_sentinel.logging import get_logger
from mcp_sentinel.mcp.client import HTTPClient, StdioClient
from mcp_sentinel.mcp.exchange import ExchangeRecorder
from mcp_sentinel.mcp.types import MCPError
from mcp_sentinel.models import CallStatus, CheckResult, ScanResult, Target, Transport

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


class _NoClient:
    """Takes the client's place in a dry run: any use of it is an error."""

    def __init__(self) -> None:
        self.recorder = ExchangeRecorder()

    def __getattr__(self, name: str) -> NoReturn:
        raise RuntimeError(f"dry run: a check tried to use the client ({name})")


def _plan(ctx: CheckContext, check: Check) -> str:
    """Dry-run one check: add the calls it would make to the trace.

    A check that calls tools is really run, against a context that records
    instead of sending, so the plan cannot drift from what a scan does. What it
    returns is dropped: a finding would rest on answers nobody gave.
    """
    if not check.active:
        return "dry run: passive check not run"
    if not check.calls_tools:
        return f"dry run: would send {check.active_requests}"
    check.run(ctx)
    return "dry run: tool calls listed, none sent"


def _nothing_called(ctx: CheckContext, check: Check) -> str | None:
    """Explain a check that had tools to test but was not allowed to call any.

    Without this the report would show the check as run and clean.
    """
    trace = [c for c in ctx.tool_calls if c.check_id == check.id]
    if not trace or any(c.status is not CallStatus.REFUSED for c in trace):
        return None
    reasons = Counter(c.refusal.explanation for c in trace if c.refusal)
    return "no tool called: " + ", ".join(f"{n} {why}" for why, n in sorted(reasons.items()))


class Engine:
    def __init__(self, checks: list[Check], timeout: float = 15.0,
                 request_delay: float = 0.0, dry_run: bool = False) -> None:
        self.checks = checks
        self.timeout = timeout
        # Minimum seconds between requests (politeness when scanning real targets).
        self.request_delay = request_delay
        # List what the active checks would send, and send none of it.
        self.dry_run = dry_run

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
        result = ScanResult(version=__version__, target=target, dry_run=self.dry_run)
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

            if self.dry_run:
                ctx.dry_run = True
                ctx.client = cast("MCPClientT", _NoClient())
            elif not target.authorized and any(c.active for c in self.checks):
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
                if check.active and not ctx.allow_active and not self.dry_run:
                    cr.skipped_reason = "active check skipped: target not authorized"
                    cr.finished_at = datetime.now(UTC)
                    result.check_results.append(cr)
                    log.info("skip %s (needs authorization)", check.id)
                    continue
                try:
                    if self.dry_run:
                        cr.skipped_reason = _plan(ctx, check)
                    else:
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
