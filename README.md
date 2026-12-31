# MCP Sentinel

[![CI](https://github.com/ItAkIlA/mcp-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/ItAkIlA/mcp-sentinel/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-392%20passing-brightgreen.svg)](tests/)
[![Coverage](https://img.shields.io/badge/coverage-93%25-brightgreen.svg)](#development)

**An offensive-security testing framework for Model Context Protocol (MCP) servers and AI-agent tool integrations.**

MCP Sentinel connects to an MCP server, enumerates its attack surface, and runs a battery of security checks spanning tool poisoning, prompt injection, excessive permissions, sensitive-data exposure, SSRF, and authentication/authorization. It ships with an isolated lab of intentionally vulnerable and deliberately hardened MCP servers so every check is reproducible end-to-end.

> ⚠️ **Authorized use only.** Active (intrusive) checks run **only** against targets you explicitly mark as authorized, and call **only** the tools you name. Use this tool against systems you own or have written permission to test. See [SECURITY.md](SECURITY.md).

---

## Why

MCP lets LLM agents call external tools and read external resources. That turns a server's *metadata* (tool descriptions, prompt templates, server instructions) and its *tools* (URL fetchers, file readers, command runners) into a security boundary that most web/appsec tooling doesn't understand. MCP Sentinel treats the MCP server as the target and the connected agent as the victim, and tests the boundary accordingly.

## Architecture

```
                 ┌──────────────────────────────────────────────┐
                 │                 CLI (Typer)                   │
                 │   scan · discover · list-checks · lab         │
                 └───────────────┬──────────────────────────────┘
                                 │
                        ┌────────▼─────────┐        ┌───────────────────┐
                        │      Engine      │        │     Registry      │
                        │  enumerate once, │◄──────►│  all checks by id │
                        │  gate active     │        └───────────────────┘
                        │  checks on auth  │
                        └───┬─────────┬────┘
                            │         │
        ┌───────────────────▼──┐   ┌──▼────────────────────────────────┐
        │   MCP client         │   │   Checks (pluggable modules)       │
        │  HTTP + stdio        │   │  discovery · tool_poisoning        │
        │  JSON-RPC handshake  │   │  prompt_injection (direct/indirect)│
        └───────────┬──────────┘   │  excessive_permissions             │
                    │              │  sensitive_data · ssrf · auth      │
                    │              └──────────────┬─────────────────────┘
          ┌─────────▼──────────┐                  │
          │   Target MCP       │          ┌───────▼────────┐
          │   server           │          │   Findings     │
          └────────────────────┘          │ (typed, scored)│
                                          └───────┬────────┘
                                          ┌───────▼────────┐
                                          │  Reporting     │
                                          │  JSON · HTML   │
                                          └────────────────┘
```

The engine connects once, performs read-only enumeration into a shared context, then runs each selected check. Passive checks always run; active checks are skipped unless the target is attested authorized, and even then they call no tool you have not named. See [docs/architecture.md](docs/architecture.md) and the [threat model](docs/threat-model.md).

**Transports.** The client implements MCP **Streamable HTTP** (JSON *and* `text/event-stream`/SSE responses, `Mcp-Session-Id` capture + echo, `MCP-Protocol-Version` header) and **stdio**. Interoperability is validated against the **official MCP Python SDK** over both transports (`tests/test_sdk_interop.py`, run via `pip install -e ".[dev,interop]"`).

## Supported security checks

| Check ID | Category | Mode | Detects | Key limitation |
|---|---|---|---|---|
| `discovery.enumerate` | discovery | passive | Server fingerprint; tool/resource/prompt inventory; presence of instructions | Establishes surface, not vulnerabilities |
| `tool_poisoning.static` | tool poisoning | passive | Agent-manipulation content + hidden unicode in tool/prompt metadata & server instructions | Signature-based; misses novel phrasings |
| `prompt_injection.indirect` | prompt injection | passive | Stored injection content in resources and prompt templates | Pattern-based |
| `prompt_injection.direct` | prompt injection | **active** | Attacker input reflected verbatim into tool output (confirmed injection channel) | Measures reflection, not whether an LLM obeys |
| `excessive_permissions.capability` | excessive permissions | passive | Dangerous/over-broad capabilities inferred from tool names, params & schema | Can't see server-side sandboxing; FIRM, not CONFIRMED |
| `tool_injection.probe` | injection | **active** | Command injection, path traversal & SSTI confirmed by injecting safe payloads into tool params | Blind injection with no observable output; benign payloads only |
| `sensitive_data.exposure` | sensitive data | passive | Secrets/keys/PII in metadata and resource bodies | Pattern-based; misses bespoke formats |
| `ssrf.oob_callback` | ssrf | **active** | SSRF via OOB callback — local loopback canary (CONFIRMED) or an external collaborator via `--oob-url` for remote targets (TENTATIVE, verified manually) | Blind SSRF with no callback; external mode needs manual verification |
| `auth.enforcement` | auth | **active** | Missing / broken authentication on protected operations | Single-principal; no fine-grained authz; probe errors are reported as inconclusive |
| `transport.plaintext` | transport | passive | MCP endpoint served over plaintext HTTP to a non-loopback host | Encryption on/off only; not TLS config |
| `transport.origin_validation` | transport | **active** | Missing `Origin` validation (DNS-rebinding risk) per the MCP spec | Can't tell if a fronting proxy validates instead |

Run `mcp-sentinel list-checks` for the live list.

## Quick start

```bash
# 1. Install (editable, from a source checkout)
pip install -e ".[dev]"

# 2. Start an intentionally vulnerable lab server (loopback only)
mcp-sentinel lab vulnerable --port 9100     # also: poisoned | secure

# 3. In another shell: see which tools a scan could call, without calling any
mcp-sentinel scan --url http://127.0.0.1:9100/mcp --dry-run

# 4. Scan (authorized because it's your lab), naming the tools it may call
mcp-sentinel scan --url http://127.0.0.1:9100/mcp --authorized \
    --allow-active-tool fetch_url --allow-active-tool echo \
    --json report.json --html report.html
```

See [installation](docs/installation.md) and [usage](docs/usage.md) for the full guide, config files, CI gating, and stdio targets.

## Sample output

```
    Findings for
      lab-vuln
┏━━━━━━━━━━┳━━━━━━━┓
┃ Severity ┃ Count ┃
┡━━━━━━━━━━╇━━━━━━━┩
│ critical │     2 │
│ high     │     4 │
│ medium   │     7 │
│ low      │     0 │
│ info     │     2 │
└──────────┴───────┘
CRITICAL Tool exposes arbitrary-command-execution (run_command)
CRITICAL Secret exposed in resource (file:///secrets/config)
HIGH     SSRF confirmed on tool 'fetch_url' (fetch_url.url)
HIGH     Poisoned server instructions: hidden-from-user (initialize.instructions)
MEDIUM   Input reflected into output of tool 'echo' (echo.text)
...
```

A full JSON and a rendered HTML report for the vulnerable lab are checked in under [`docs/reports/`](docs/reports/), alongside the raw [`terminal-demo.txt`](docs/reports/terminal-demo.txt). Every finding there binds to the exact JSON-RPC exchange that proves it: the HTML report shows a collapsible **Proof** block (request + response, redacted) and the JSON report carries it under `evidence_detail`.

### Real-world validation

MCP Sentinel was run against local, sandboxed instances of six open-source MCP servers (`server-everything`, `server-filesystem`, `mcp-server-git`, `mcp-server-fetch`, `markitdown-mcp`, `mcp-server-motherduck`). Every finding was then checked by hand against the server's source or its recorded answer:

| Run | Scored findings | True positives | Precision |
|---|---|---|---|
| First run | 58 | 33 | **57%** |
| After fixing the false positives it revealed | 37 | 36 | 97% |
| Six other servers, scanned for the first time | 27 | 19 | **70%** |

The second row is not an independent measure, since the fixes were made on these same servers. The third is: `server-memory`, `mcp-server-sqlite`, `mcp-shell-server`, `office-word-mcp-server`, `mongodb-mcp-server` and `@playwright/mcp` had never been scanned, and the scanner was not changed afterwards. Most true positives describe what a tool is able to do. One is a vulnerability, an SSRF in `markitdown-mcp` that was already public. Verdicts, evidence, method and known misses are in [`validation/`](validation/README.md).

Earlier runs also shaped the checks:

- **`mcp-server-time`** — the direct-injection check initially rated its invalid-input error echoes as HIGH. That was noise: the reflection only appears in a validation error. It drove a severity-calibration fix — reflection into a *successful* result is `MEDIUM`, reflection in an *error* result is `LOW`.
- **`mcp-server-fetch`** — correctly flagged for `network-egress` (it makes outbound requests), and **not** false-flagged for SSRF (it does not fetch the loopback canary), i.e. no false positive on a URL-fetching tool.

## Reports & CI

- `--json report.json` — machine-readable report (schema `1.2`) for diffing and ingestion.
- `--html report.html` — self-contained HTML report (no external assets).
- Both list every tool call the active checks sent, and every tool they were refused, with the reason.
- `--fail-on {info,low,medium,high,critical}` — process exits non-zero when a finding at or above the threshold is present, so a scan can gate a pipeline. See the [CI workflow](.github/workflows/ci.yml).

## Limitations

MCP Sentinel reports **evidence for human review, not proof of exploitability**. Specifically:

- Passive capability/metadata checks (`excessive_permissions`, `tool_poisoning`, `sensitive_data`) are signature/heuristic based: they flag what is *exposed*, cannot see server-side sandboxing or implementation, and will miss novel phrasings or bespoke secret formats.
- `prompt_injection.direct` confirms that input is *reflected* into the agent's context — the precondition for injection — not that a downstream model obeys it (that depends on the agent).
- Active checks fill one parameter per call. A tool with several required parameters usually rejects such a call, so it is listed as called but was not really tested.
- `ssrf.oob_callback` confirms SSRF directly when the server reaches the loopback canary (local/lab targets). For remote targets, pass `--oob-url` (interactsh / Burp Collaborator): the check delivers token-tagged payloads, but confirmation is manual (you verify the callback on your collaborator), so those findings are `TENTATIVE`. Fully blind SSRF with no callback remains out of scope.
- Active checks call only the tools named with `--allow-active-tool`, and never one that looks side-effecting (`delete_file`, `git_commit`, `send_email`, ...) or that the server annotates as such, even if named. The other tools are not actively tested; the report lists those that were refused. A tool with no text parameter gives the active checks nothing to test and is not listed. The side-effect filter relies on what the server says about its tools and is a heuristic, so review a tool before naming it.
- `auth.enforcement` authenticates as a single operator; it does not test cross-principal authorization, token scopes, or network-layer auth.
- The HTTP client implements the Streamable HTTP transport (JSON + SSE responses, session id, protocol-version header) and is interop-tested against the official MCP Python SDK. For OAuth it supports the **client-credentials grant** (machine-to-machine: token caching, auto-refresh on expiry/401) and static bearer tokens. It does **not** implement the interactive authorization-code + PKCE flow (which needs a human/browser and doesn't fit an automated scanner), server-initiated streams over a standalone `GET` SSE channel, or stream resumability / event-store replay.

Each check documents what it detects *and cannot detect* in its module docstring and in the `list-checks` output.

## Development

```bash
pip install -e ".[dev]"
pytest            # 392 tests, run checks against the lab
ruff check .
mypy src
```

## License

MIT — see [LICENSE](LICENSE).
