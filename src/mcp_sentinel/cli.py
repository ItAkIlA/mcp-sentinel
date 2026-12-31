"""Command-line interface for MCP Sentinel (Typer)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

import mcp_sentinel.checks  # noqa: F401 - registers built-in checks
from mcp_sentinel import __version__
from mcp_sentinel.config import ConfigError, load_targets
from mcp_sentinel.engine import Engine
from mcp_sentinel.logging import configure_logging, printable
from mcp_sentinel.models import (
    CallStatus,
    OAuthConfig,
    ScanResult,
    Severity,
    Target,
    Transport,
)
from mcp_sentinel.registry import all_checks, instantiate
from mcp_sentinel.reporting import write_html_report, write_json_report

app = typer.Typer(
    add_completion=False,
    help="Offensive security testing framework for MCP servers.",
    no_args_is_help=True,
)
console = Console()

_SEV_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}

# Exit codes usable for CI gating.
EXIT_OK = 0
EXIT_FINDINGS = 2
EXIT_ERROR = 1


def _plain(text: object) -> str:
    """Text from the target or a config file, printed as is: no Rich markup, no controls."""
    return escape(printable(text))


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"mcp-sentinel {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging."),
) -> None:
    configure_logging("DEBUG" if verbose else "INFO")


def _print_tool_calls(result: ScanResult) -> None:
    """Say which tools the active checks called, and which they left untested."""
    called = result.calls_per_tool()
    if called and not result.dry_run:
        listing = ", ".join(f"{_plain(tool)} x{n}" for tool, n in called.items())
        console.print(f"\nTool calls sent: {sum(called.values())} ({listing})")
    untested: dict[str, list[str]] = {}
    for tool, why in result.tools_not_called().items():
        untested.setdefault(why, []).append(_plain(tool))
    label = "Would not be tested" if result.dry_run else "Not tested"
    for why, tools in untested.items():
        console.print(f"[yellow]{label}[/] ({why}): {', '.join(tools)}")


def _print_plan(result: ScanResult) -> None:
    """Output of a dry run: every request the active checks would send."""
    result = result.redacted()
    console.print(f"[bold]Dry run for {_plain(result.target.name)}[/]: no tool was called.")
    planned = [c for c in result.tool_calls if c.status is CallStatus.PLANNED]
    if planned:
        table = Table(title=f"Tool calls a scan would send ({len(planned)})")
        for column in ("Tool", "Check", "Arguments"):
            table.add_column(column, overflow="fold")
        for c in planned:
            table.add_row(_plain(c.tool), c.check_id,
                          _plain(json.dumps(c.arguments, ensure_ascii=False)))
        console.print(table)
    elif not result.errors:
        console.print("A scan would call no tool.")
    _print_tool_calls(result)
    for cr in result.check_results:
        reason = (cr.skipped_reason or "").removeprefix("dry run: ")
        if reason.startswith("would send"):
            console.print(f"{cr.check_id} {reason}")
    if not result.target.authorized:
        console.print("[yellow]The scan itself also needs --authorized.[/]")
    for e in result.errors:
        console.print(f"[red]{_plain(e)}[/]")


def _print_summary(result: ScanResult) -> None:
    result = result.redacted()
    counts = result.severity_counts()
    table = Table(title=f"Findings for {_plain(result.target.name)}", show_lines=False)
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    for sev in ["critical", "high", "medium", "low", "info"]:
        table.add_row(f"[{_SEV_STYLE[sev]}]{sev}[/]", str(counts[sev]))
    console.print(table)

    order = {s: i for i, s in enumerate(
        [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO])}
    for f in sorted(result.findings, key=lambda x: order[x.severity]):
        style = _SEV_STYLE[f.severity.value]
        loc = f" [dim]({_plain(f.location)})[/]" if f.location else ""
        console.print(f"[{style}]{f.severity.value.upper():8}[/] {_plain(f.title)}{loc}")
    _print_tool_calls(result)
    if result.errors:
        console.print("\n[yellow]Scan notes:[/]")
        for e in result.errors:
            console.print(f"  - {_plain(e)}")


def _build_target(
    url: str | None,
    stdio: str | None,
    name: str | None,
    token: str | None,
    authorized: bool,
    oauth: OAuthConfig | None = None,
    oob_url: str | None = None,
    allow_active_tools: list[str] | None = None,
) -> Target:
    if url and stdio:
        console.print("[red]Provide either --url or --stdio, not both.[/]")
        raise typer.Exit(EXIT_ERROR)
    if url:
        return Target(
            name=name or url, transport=Transport.HTTP, url=url,
            auth_token=token, oauth=oauth, oob_url=oob_url, authorized=authorized,
            allow_active_tools=allow_active_tools or [],
        )
    if stdio:
        import shlex

        return Target(
            name=name or stdio, transport=Transport.STDIO,
            command=shlex.split(stdio), authorized=authorized,
            allow_active_tools=allow_active_tools or [],
        )
    console.print("[red]A target is required: use --url, --stdio, or --config.[/]")
    raise typer.Exit(EXIT_ERROR)


@app.command("list-checks")
def list_checks() -> None:
    """List all available security checks and what they detect."""
    table = Table(title="MCP Sentinel checks")
    table.add_column("ID", style="bold")
    table.add_column("Category")
    table.add_column("Mode")
    table.add_column("What it detects")
    for cls in all_checks():
        inst = cls()
        table.add_row(
            cls.id,
            cls.category.value,
            "[red]active[/]" if inst.active else "passive",
            inst.helps_detect(),
        )
    console.print(table)


@app.command()
def discover(
    url: Optional[str] = typer.Option(None, help="HTTP MCP endpoint URL."),
    stdio: Optional[str] = typer.Option(None, help="Command to launch a stdio MCP server."),
    token: Optional[str] = typer.Option(None, help="Bearer token."),
) -> None:
    """Connect to a target and print its tool/resource/prompt inventory."""
    target = _build_target(url, stdio, None, token, authorized=False)
    engine = Engine(checks=instantiate(include=["discovery.enumerate"]))
    result = engine.scan(target).redacted()
    if result.errors:
        console.print(f"[red]{_plain(result.errors[0])}[/]")
        raise typer.Exit(EXIT_ERROR)
    for cr in result.check_results:
        for f in cr.findings:
            console.print(f"[bold]{_plain(f.title)}[/]")
            ev = f.evidence
            if "tools" in ev:
                console.print(f"  tools:     {_plain(', '.join(ev['tools'])) or '(none)'}")
                console.print(f"  resources: {_plain(', '.join(ev['resources'])) or '(none)'}")
                console.print(f"  prompts:   {_plain(', '.join(ev['prompts'])) or '(none)'}")


@app.command()
def scan(
    url: Optional[str] = typer.Option(None, help="HTTP MCP endpoint URL."),
    stdio: Optional[str] = typer.Option(None, help="Command to launch a stdio MCP server."),
    config: Optional[Path] = typer.Option(None, help="JSON config with one or more targets."),
    name: Optional[str] = typer.Option(None, help="Target name (for single-target mode)."),
    token: Optional[str] = typer.Option(None, help="Static bearer token (http)."),
    oauth_token_url: Optional[str] = typer.Option(
        None, help="OAuth token endpoint for the client-credentials grant (http)."),
    oauth_client_id: Optional[str] = typer.Option(None, help="OAuth client id."),
    oauth_client_secret: Optional[str] = typer.Option(None, help="OAuth client secret."),
    oauth_scope: Optional[str] = typer.Option(None, help="OAuth scope (optional)."),
    oob_url: Optional[str] = typer.Option(
        None, help="External OOB collaborator URL (interactsh/Burp) for remote SSRF testing."),
    authorized: bool = typer.Option(
        False, "--authorized",
        help="Attest that active testing of the target is authorized (enables active checks).",
    ),
    allow_active_tool: Optional[list[str]] = typer.Option(
        None, "--allow-active-tool", metavar="NAME",
        help="Exact name of a tool active checks may call; repeat for each tool. "
             "Without it, no tool is called."),
    passive: bool = typer.Option(False, "--passive", help="Run passive checks only."),
    dry_run: bool = typer.Option(
        False, "--dry-run",
        help="List the tool calls active checks would send, without sending any. "
             "Does not need --authorized."),
    delay: float = typer.Option(
        0.0, "--delay",
        help="Minimum seconds between requests (rate-limit / politeness for real targets)."),
    include: Optional[str] = typer.Option(None, help="Comma-separated check ids/categories to run."),
    exclude: Optional[str] = typer.Option(None, help="Comma-separated check ids/categories to skip."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Write JSON report to this path."),
    html_out: Optional[Path] = typer.Option(None, "--html", help="Write HTML report to this path."),
    fail_on: str = typer.Option(
        "high", help="Minimum severity that makes the process exit non-zero (for CI)."),
) -> None:
    """Run a security assessment against one or more MCP targets."""
    if config:
        if allow_active_tool:
            # Which of the targets would it apply to? Ask rather than ignore it.
            console.print("[red]With --config, list the tools under 'allow_active_tools' in "
                          "each target instead of using --allow-active-tool.[/]")
            raise typer.Exit(EXIT_ERROR)
        try:
            targets = load_targets(config)
        except ConfigError as e:
            console.print(f"[red]Config error:[/] {escape(str(e))}")
            raise typer.Exit(EXIT_ERROR) from None
    else:
        oauth_cfg: OAuthConfig | None = None
        if oauth_token_url:
            if not (oauth_client_id and oauth_client_secret):
                console.print(
                    "[red]--oauth-token-url requires --oauth-client-id and "
                    "--oauth-client-secret.[/]"
                )
                raise typer.Exit(EXIT_ERROR)
            oauth_cfg = OAuthConfig(
                token_url=oauth_token_url, client_id=oauth_client_id,
                client_secret=oauth_client_secret, scope=oauth_scope,
            )
        targets = [_build_target(url, stdio, name, token, authorized,
                                 oauth=oauth_cfg, oob_url=oob_url,
                                 allow_active_tools=allow_active_tool)]

    inc = include.split(",") if include else None
    exc = exclude.split(",") if exclude else None

    worst: Severity | None = None
    had_error = False

    for target in targets:
        checks = instantiate(include=inc, exclude=exc, passive_only=passive)
        engine = Engine(checks=checks, request_delay=delay, dry_run=dry_run)
        result = engine.scan(target)
        if dry_run:
            _print_plan(result)
        else:
            _print_summary(result)

        if json_out:
            p = write_json_report(result, json_out)
            console.print(f"[green]JSON report:[/] {p}")
        if html_out:
            p = write_html_report(result, html_out)
            console.print(f"[green]HTML report:[/] {p}")

        if result.errors:
            had_error = True
        hs = result.highest_severity
        if hs and (worst is None or hs > worst):
            worst = hs

    # CI gating.
    threshold = {
        "critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
        "low": Severity.LOW, "info": Severity.INFO,
    }.get(fail_on.lower(), Severity.HIGH)

    if worst is not None and worst.rank >= threshold.rank:
        raise typer.Exit(EXIT_FINDINGS)
    if had_error:
        raise typer.Exit(EXIT_ERROR)
    raise typer.Exit(EXIT_OK)


@app.command()
def lab(
    which: str = typer.Argument("vulnerable", help="Which lab server: vulnerable | poisoned | secure."),
    port: int = typer.Option(9100, help="Port to bind."),
    host: str = typer.Option(
        "127.0.0.1", help="Bind address. Keep 127.0.0.1 unless running inside a container."),
) -> None:
    """Run an intentionally vulnerable (or hardened) MCP lab server locally."""
    # The lab lives at the repository root (not inside the installed package).
    # Locate it relative to this file so the command works from an editable
    # install or a source checkout alike.
    root = Path(__file__).resolve().parents[2]
    if (root / "lab").is_dir() and str(root) not in sys.path:
        sys.path.insert(0, str(root))
    try:
        from lab.servers import (
            injectable_server,
            poisoned_tools_server,
            secure_server,
            vulnerable_server,
        )
    except ModuleNotFoundError:
        console.print(
            "[red]Lab servers not found.[/] Run this command from a source checkout "
            "(the 'lab/' directory must be present)."
        )
        raise typer.Exit(EXIT_ERROR) from None

    builders = {
        "vulnerable": vulnerable_server.build,
        "poisoned": poisoned_tools_server.build,
        "secure": secure_server.build,
        "injectable": injectable_server.build,
    }
    if which not in builders:
        console.print(f"[red]unknown lab server '{which}'. Choose: {', '.join(builders)}[/]")
        raise typer.Exit(EXIT_ERROR)
    server = builders[which]()
    console.print(f"[yellow]Starting '{which}' lab server on {host}:{port} (Ctrl-C to stop)[/]")
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(
            "[red]Warning:[/] binding a deliberately vulnerable server to a non-loopback "
            "address. Only do this in an isolated network."
        )
    server.run_forever(host=host, port=port)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(app())
