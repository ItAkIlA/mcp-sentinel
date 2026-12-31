# Usage

## Commands

```
mcp-sentinel list-checks      # list checks and what each detects
mcp-sentinel discover ...     # connect and print the tool/resource/prompt inventory
mcp-sentinel scan ...         # run a security assessment
mcp-sentinel lab <which>      # run a local lab server (vulnerable|poisoned|secure)
```

Global flags: `--verbose/-v` (debug logging to stderr), `--version`.

## Discover

```bash
mcp-sentinel discover --url http://127.0.0.1:9100/mcp
mcp-sentinel discover --stdio "python my_server.py"
```

## Scan

HTTP target:

```bash
mcp-sentinel scan --url http://127.0.0.1:9100/mcp --authorized \
    --allow-active-tool fetch_url --allow-active-tool echo \
    --json report.json --html report.html
```

stdio target (a local MCP server launched as a subprocess):

```bash
mcp-sentinel scan --stdio "python path/to/server.py" --authorized \
    --allow-active-tool search
```

With a static bearer token:

```bash
mcp-sentinel scan --url https://mcp.example.com/mcp --token "$MCP_TOKEN" --authorized
```

With OAuth 2.1 client-credentials (machine-to-machine):

```bash
mcp-sentinel scan --url https://mcp.example.com/mcp --authorized \
    --oauth-token-url https://auth.example.com/oauth/token \
    --oauth-client-id "$CLIENT_ID" \
    --oauth-client-secret "$CLIENT_SECRET" \
    --oauth-scope "mcp:read"
```

The client fetches an access token, caches it, and refreshes it automatically
on expiry or a `401`. The interactive authorization-code flow is not supported
(a scanner runs unattended). OAuth can also be set per-target in a config file:

```json
{
  "name": "prod",
  "transport": "http",
  "url": "https://mcp.example.com/mcp",
  "authorized": true,
  "oauth": {
    "token_url": "https://auth.example.com/oauth/token",
    "client_id": "REDACTED",
    "client_secret": "REDACTED",
    "scope": "mcp:read"
  }
}
```

### Authorization

Active checks (`ssrf.oob_callback`, `prompt_injection.direct`,
`tool_injection.probe`, `auth.enforcement`, `transport.origin_validation`) run
**only** with
`--authorized`, your attestation that you are permitted to test the target.
Without it, only passive checks run and active ones are reported as skipped.

### Allowing tools

`--authorized` alone calls no tool. Name each tool the active checks may call:

```bash
mcp-sentinel scan --url http://127.0.0.1:9100/mcp --authorized \
    --allow-active-tool fetch_url --allow-active-tool echo
```

- Names must match exactly. There is no wildcard.
- Tools that look side-effecting (`delete_file`, `send_email`, `post_webhook`,
  ...) are never called, even if you name them.
- The checks that call no tool (`auth.enforcement`,
  `transport.origin_validation`) only need `--authorized`.
- Tools the checks were refused are listed at the end of the scan and in the
  reports. No finding on such a tool does not mean it is safe. A tool with no
  text parameter is not tested either, and is not listed.

What a tool really does is known to its server only. Read its documentation
before naming it, all the more so for tools that run commands or queries:
`tool_injection.probe` does call those once they are named.

### Dry run

`--dry-run` connects, lists what the server offers, and shows every tool call a
scan would send, with its arguments. It sends none of them, runs no check, and
does not need `--authorized`.

```bash
mcp-sentinel scan --url https://mcp.example.com/mcp --dry-run \
    --allow-active-tool search
```

Run it first without `--allow-active-tool` to see which tools could be named.

### Scanning real targets responsibly

When testing a real (authorized, in-scope) target, pace the scan so you do not
hammer it — many programs require it:

```bash
mcp-sentinel scan --url https://mcp.example.com/mcp --authorized \
    --passive --delay 1.0
```

`--delay` sets the minimum seconds between requests. Start with `--passive`
(no intrusive checks) and a conservative delay, and only escalate to active
checks if the program's rules allow it.

### Remote SSRF (external out-of-band)

A remote target cannot reach the local loopback canary, so for SSRF against a
remote endpoint, point the check at an external collaborator you control
(interactsh, Burp Collaborator):

```bash
mcp-sentinel scan --url https://mcp.example.com/mcp --authorized \
    --include ssrf.oob_callback --allow-active-tool fetch \
    --oob-url https://YOUR-ID.oast.fun
```

The check sends token-tagged payloads to the URL-accepting tools you named. It
cannot observe the callback itself, so findings are `TENTATIVE` and carry a correlation token
— confirm SSRF by checking your collaborator for an interaction from that token.

### Selecting checks

```bash
# Only specific checks or whole categories:
mcp-sentinel scan --url ... --include ssrf.oob_callback,tool_poisoning.static
mcp-sentinel scan --url ... --include prompt_injection          # category
mcp-sentinel scan --url ... --exclude discovery.enumerate
mcp-sentinel scan --url ... --passive                           # passive only
```

### Config file (multiple targets)

`targets.json`:

```json
[
  {
    "name": "lab-vuln",
    "transport": "http",
    "url": "http://127.0.0.1:9100/mcp",
    "authorized": true,
    "allow_active_tools": ["fetch_url", "echo"]
  },
  {
    "name": "staging",
    "transport": "http",
    "url": "https://mcp.staging.example.com/mcp",
    "auth_token": "REDACTED",
    "authorized": true
  }
]
```

```bash
mcp-sentinel scan --config targets.json --json out.json
```

`allow_active_tools` is set per target. `--allow-active-tool` is refused with
`--config`, since it would not say which target it is meant for.

## Reports

- `--json PATH` — schema-versioned JSON (summary + full result). Good for
  diffing between runs and ingestion.
- `--html PATH` — a single self-contained HTML file.

Your own credentials (`--token`, headers, OAuth client secret, and credentials in
the URL or stdio command) are replaced with `***REDACTED***` in reports and
console output.

Each finding in the HTML report has a collapsible **Proof** block showing the
exact JSON-RPC request and response that demonstrate it (redacted); the JSON
report carries the same under each finding's `evidence_detail`. A finding whose confidence is not `CONFIRMED` (e.g. external out-of-band SSRF)
shows the delivered payload but no proof, so the evidence matches the verdict.

Both reports also hold the call trace: every tool call the active checks sent
(`result.tool_calls` in JSON, schema 1.2), with its arguments and the id of its
exchange, and every tool they were refused, with the reason.

Samples (regenerated from the lab):
[`sample-report.json`](reports/sample-report.json) /
[`.html`](reports/sample-report.html) (vulnerable lab) and
[`sample-injection-report.json`](reports/sample-injection-report.json) /
[`.html`](reports/sample-injection-report.html) (command injection, path
traversal and SSTI with evidence).

## CI gating

`--fail-on` sets the minimum severity that makes the process exit non-zero:

```bash
mcp-sentinel scan --url ... --authorized --fail-on high --json report.json
# exit 0 = nothing at/above high
# exit 2 = at least one finding at/above high
# exit 1 = scan error (could not connect, etc.)
```

Example GitHub Actions usage is in [.github/workflows/ci.yml](../.github/workflows/ci.yml).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed; nothing at/above `--fail-on`, or a dry run |
| 1 | Scan error (connection/handshake failure) |
| 2 | Findings at/above `--fail-on` present |
