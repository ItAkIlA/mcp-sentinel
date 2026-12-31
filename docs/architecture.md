# Architecture

MCP Sentinel is a small, modular framework. Each layer has a single
responsibility and a typed contract with its neighbours.

## Layers

### 1. Transport / MCP client (`mcp_sentinel.mcp`)

A dependency-free client (stdlib `urllib`/`subprocess` only) that speaks the
MCP JSON-RPC subset the scanner needs: `initialize`, `tools/list`,
`resources/list`, `prompts/list`, `resources/read`, `tools/call`.

- `HTTPClient` — the MCP **Streamable HTTP** transport:
  - `Accept: application/json, text/event-stream`; parses either a single JSON
    object or an SSE (`text/event-stream`) body, selecting the JSON-RPC message
    matching the request id (`_parse_sse` / `_select_response`).
  - captures the `Mcp-Session-Id` returned at `initialize` and echoes it on
    every subsequent request; sends the negotiated `MCP-Protocol-Version`.
  - optional `Authorization: Bearer` header with per-call token override (used
    by the auth check).
  - all transport errors (timeout, refused, reset, malformed body) are
    normalised to `MCPError` so callers never see a raw socket exception.
- `StdioClient` — launches a local MCP server as a subprocess and exchanges
  newline-delimited JSON-RPC messages, with a per-call read deadline so a hung
  server cannot block the scanner.

Both clients record every JSON-RPC exchange (`mcp/exchange.py`): the message as
sent, the raw reply or transport error, timing and HTTP status. Header values are
hidden at capture, except known protocol headers such as `Origin`. Params and
bodies are kept raw in memory, so an exchange must be redacted before it leaves
the process.

Every finding that makes a claim carries an `Evidence` object (`models.Evidence`):
a one-line summary, the payload sent (active checks), the response field that
proves it, and redacted snapshots of the exchange(s) it came from, referenced by
id. `build_evidence` redacts operator credentials and known secrets at build
time, so evidence is redacted from the start; `ScanResult.redacted()` repeats it
as defence in depth. `proof` is left empty when a finding is not directly
observed (e.g. out-of-band SSRF verified on a collaborator), keeping the
confidence level honest. Evidence is not yet rendered in reports (that is the
next step).

Interoperability is validated against the official MCP Python SDK over both
transports (`tests/test_sdk_interop.py`).

Not implemented: the MCP OAuth 2.1 authorization flow (static bearer tokens
only), server-initiated `GET`/SSE streams, and stream resumability.

`mcp_sentinel.mcp.server.MCPServer` is a matching tiny HTTP server used *only*
to build the lab targets; it is not a production server.

### 2. Models (`mcp_sentinel.models`)

Pydantic models form the contract shared by every layer:

- `Target` — a server to assess. Carries the `authorized` attestation that
  gates active testing, and `allow_active_tools`, the only tools active checks
  may call. Validates transport-specific fields.
- `Finding` — one observation: severity, confidence, category, CWE, evidence,
  remediation, references, location. Evidence blobs are truncated so reports
  stay bounded.
- `CheckResult` / `ScanResult` — per-check and per-scan aggregates with timing,
  errors, skip reasons, and severity rollups.
- `ToolCall` — one entry of the call trace (`ScanResult.tool_calls`): a call
  that was sent (or planned, in a dry run), or a tool that was refused and why.

`Severity` is rank-ordered (info < low < medium < high < critical) with
explicit comparison operators, because it is a `str` enum and would otherwise
compare lexically.

### 3. Checks (`mcp_sentinel.checks`)

Each check subclasses `Check` and declares:

- `id`, `name`, `category`, `description`
- `active` — `True` for intrusive checks (send crafted inputs / extra
  requests). Active checks run only against authorized targets.
- `calls_tools` or `active_requests`, for an active check — whether it calls
  tools, or else what it sends. A dry run runs the former and quotes the latter.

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

Active checks call tools through the context only: `ctx.may_call(check, tool)`
says whether they may and records a refusal, then `ctx.call_tool(check, tool,
arguments)` applies the same rules again, records the call and sends it. The
rules are in `checks/safety.py`: the operator named the tool, and its metadata
does not suggest a side effect.

In a dry run the engine enumerates, replaces the client with an object that
fails on any use, and runs the checks that call tools with a context that
records instead of sending. The plan therefore comes from the code a scan runs.

### 5. Reporting (`mcp_sentinel.reporting`)

Every output (JSON, HTML, console) is built from `ScanResult.redacted()`, a copy
with the operator's credentials removed. New outputs must do the same. Console
output of server-supplied text also goes through `_plain()` in the CLI.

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
