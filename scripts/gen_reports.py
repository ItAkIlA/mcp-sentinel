"""Regenerate the sample reports under ``docs/reports/`` from the lab servers.

Runs a full *authorized* scan against two lab targets and writes the JSON and
HTML reports plus a plain-text terminal demo. Everything written here is real
scanner output (nothing is hand-edited), so re-run this after changing a report
format or a check and commit the result:

    python scripts/gen_reports.py

The two targets are chosen to cover the major finding classes with evidence:

* ``vulnerable-mcp``  — secret exposure, poisoned instructions, SSRF, auth gaps.
* ``injectable-mcp``  — command injection, path traversal and SSTI, each bound
  to the request/response that confirms it.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lab.servers import injectable_server, vulnerable_server  # noqa: E402

from mcp_sentinel import cli  # noqa: E402
from mcp_sentinel.engine import Engine  # noqa: E402
from mcp_sentinel.mcp.server import MCPServer  # noqa: E402
from mcp_sentinel.models import ScanResult, Target, Transport  # noqa: E402
from mcp_sentinel.registry import instantiate  # noqa: E402
from mcp_sentinel.reporting import write_html_report, write_json_report  # noqa: E402

OUT = ROOT / "docs" / "reports"


def scan(server: MCPServer, name: str, allow: list[str]) -> ScanResult:
    """Serve a lab target on loopback, scan it authorized, and tidy up."""
    host, port = server.serve("127.0.0.1", 0)
    try:
        target = Target(
            name=name,
            transport=Transport.HTTP,
            url=f"http://{host}:{port}/mcp",
            authorized=True,
            allow_active_tools=allow,
        )
        return Engine(instantiate()).scan(target)
    finally:
        server.stop()


def terminal_demo(result: ScanResult) -> str:
    """Capture the CLI summary the same way a real run prints it."""
    from rich.console import Console

    rec = Console(record=True, width=100)
    original = cli.console
    cli.console = rec
    try:
        rec.print(f"$ mcp-sentinel scan --url {result.target.url} --authorized \\")
        rec.print("    " + " ".join(
            f"--allow-active-tool {tool}" for tool in result.target.allow_active_tools))
        rec.print()
        cli._print_summary(result)
    finally:
        cli.console = original
    return rec.export_text()


def _report(result: ScanResult, stem: str) -> None:
    write_json_report(result, OUT / f"{stem}.json")
    write_html_report(result, OUT / f"{stem}.html")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    vuln = scan(vulnerable_server.build(), "vulnerable-mcp",
                ["fetch_url", "run_command", "read_file", "echo"])
    _report(vuln, "sample-report")

    inj = scan(injectable_server.build(), "injectable-mcp", ["ping", "read_doc", "render"])
    _report(inj, "sample-injection-report")

    (OUT / "terminal-demo.txt").write_text(terminal_demo(vuln), encoding="utf-8")

    print(f"wrote reports to {OUT}")
    for res, label in ((vuln, "vulnerable"), (inj, "injectable")):
        with_ev = sum(1 for f in res.findings if f.evidence_detail)
        print(f"  {label:11} {len(res.findings):2} findings, {with_ev:2} carry evidence")


if __name__ == "__main__":
    main()
