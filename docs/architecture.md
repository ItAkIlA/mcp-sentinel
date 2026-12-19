# Architecture

MCP Sentinel is a small, modular framework. Each layer has a single
responsibility and a typed contract with its neighbours.

## Layers

### 1. Transport / MCP client (`mcp_sentinel.mcp`)

A dependency-free client that speaks the MCP JSON-RPC subset the scanner
needs: `initialize`, `tools/list`, `resources/list`, `prompts/list`,
`resources/read`, `tools/call`.

- `HTTPClient` — JSON-RPC over HTTP POST, optional `Authorization: Bearer`
  header, per-call token override (used by the auth check).
- `StdioClient` — launches a local MCP server as a subprocess and exchanges
  newline-delimited JSON-RPC messages.

`mcp_sentinel.mcp.server.MCPServer` is a matching tiny HTTP server used *only*
to build the lab targets; it is not a production server.

### 2. Models (`mcp_sentinel.models`)

Pydantic models form the contract shared by every layer:

- `Target` — a server to assess. Carries the `authorized` attestation that
  gates active testing. Validates transport-specific fields.
- `Finding` — one observation: severity, confidence, category, CWE, evidence,
  remediation, references, location. Evidence blobs are truncated so reports
  stay bounded.
- `CheckResult` / `ScanResult` — per-check and per-scan aggregates with timing,
  errors, skip reasons, and severity rollups.

`Severity` is rank-ordered (info < low < medium < high < critical) with
explicit comparison operators, because it is a `str` enum and would otherwise
compare lexically.

### 3. Checks (`mcp_sentinel.checks`)

Each check subclasses `Check` and declares:

- `id`, `name`, `category`, `description`
- `active` — `True` for intrusive checks (send crafted inputs / extra
  requests). Active checks run only against authorized targets.

Checks receive a `CheckContext` (the connected client plus the already
enumerated tools/resources/prompts, with a shared resource-content cache) and
return a list of `Finding`s. A check never connects or re-enumerates on its
own.

Checks self-register with the global `registry` via the `@register`
decorator, so adding a module is: write the class, decorate it, import it in
`checks/__init__.py`.

### 4. Engine (`mcp_sentinel.engine`)

Owns the scan lifecycle:

1. Build the transport client, perform the handshake.
2. Enumerate tools/resources/prompts once into a `CheckContext`.
3. For each selected check: skip-if-active-and-unauthorized, else run with
   per-check error isolation and timing.
4. Aggregate into a `ScanResult`.

Enumeration failure is fatal and recorded as a synthetic `engine.connect`
result; a single check's failure is captured and never aborts the scan.

### 5. Reporting (`mcp_sentinel.reporting`)

- `json_report` — serialized `ScanResult` plus a `summary` block; stable schema
  for CI and diffing.
- `html_report` — a single self-contained HTML file (inline CSS, no external
  assets), findings ordered by severity.

### 6. CLI (`mcp_sentinel.cli`)

Typer app exposing `scan`, `discover`, `list-checks`, and `lab`. Logs go to
stderr; report/summary output goes to stdout so results can be piped. Exit
codes support CI gating (`0` clean, `2` findings at/above `--fail-on`, `1`
scan error).

## Data flow

```
Target ─▶ Engine.build_client ─▶ initialize/list* ─▶ CheckContext
                                                          │
                     ┌────────────────────────────────────┤
                     ▼                                     ▼
            passive checks (always)              active checks (authorized only)
                     │                                     │
                     └──────────────▶ Finding[] ◀──────────┘
                                         │
                                   ScanResult ─▶ JSON / HTML / console
```

## Extending

To add a check, create `mcp_sentinel/checks/my_check.py`:

```python
from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.models import Category, Confidence, Finding, Severity
from mcp_sentinel.registry import register

@register
class MyCheck(Check):
    id = "my_category.my_check"
    name = "My Check"
    category = Category.DISCOVERY
    description = "What it detects, and what it cannot."
    active = False  # or True if it sends crafted input

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings = []
        # inspect ctx.tools / ctx.resources / ctx.server_info ...
        return findings
```

Then import it in `checks/__init__.py` and add a test in `tests/` that runs it
against a lab target (both a vulnerable case and a clean case).
