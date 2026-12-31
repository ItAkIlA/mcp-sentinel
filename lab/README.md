# MCP Sentinel Lab

Reproducible MCP targets for exercising the scanner. **Intentionally
vulnerable — isolated / loopback use only.**

## Targets

| Server | Command | Purpose |
|---|---|---|
| `vulnerable` | `mcp-sentinel lab vulnerable` | Broad set of real weaknesses: SSRF, exec/file capabilities, reflected input, leaked secret, stored injection, no auth, poisoned instructions. |
| `poisoned` | `mcp-sentinel lab poisoned` | Tool/prompt metadata poisoning: hidden directives, exfiltration instructions, invisible unicode. |
| `secure` | `mcp-sentinel lab secure` | Deliberately hardened baseline: auth enforced, constrained params, SSRF-blocked fetch, no secrets. Used to verify the checks don't false-positive. |
| `injectable` | `mcp-sentinel lab injectable` | Tools vulnerable to input injection: command injection (`ping`), path traversal (`read_doc`), SSTI (`render`). Safe implementation (whitelisted arithmetic + echo substitution + read-only file read), no live shell. |

## Run locally

```bash
mcp-sentinel lab vulnerable --port 9100
# in another shell:
mcp-sentinel scan --url http://127.0.0.1:9100/mcp --authorized \
    --allow-active-tool fetch_url --allow-active-tool run_command \
    --allow-active-tool read_file --allow-active-tool echo
```

## Run in Docker

```bash
cd lab
docker compose up vulnerable     # http://127.0.0.1:9100/mcp
docker compose up poisoned       # http://127.0.0.1:9101/mcp
docker compose up secure         # http://127.0.0.1:9102/mcp
```

Ports are published to `127.0.0.1` only.

## What each target is meant to trigger

With its tools named with `--allow-active-tool`:

- **vulnerable** → `ssrf.oob_callback` (CONFIRMED), `prompt_injection.direct`
  (CONFIRMED, `echo`/`read_file`), `prompt_injection.indirect`,
  `sensitive_data.exposure` (CRITICAL secret + PII), `excessive_permissions`
  (command exec CRITICAL, file read, network egress, unconstrained params),
  `auth.enforcement` (no auth), `tool_poisoning.static` (hidden-from-user in
  server instructions).
- **poisoned** → `tool_poisoning.static` (multiple signatures + hidden
  unicode), `prompt_injection.direct` (reflected `translate`).
- **secure** → no high/critical findings; `auth.enforcement` reports auth
  enforced; SSRF not confirmed.

The credentials embedded in the vulnerable server (e.g. `sk-live-...EXAMPLE`,
`ghp_000...`) are **fake** and exist only so the secret-detection check has
something to match.

## Safety

These servers model attacker-controlled behaviour. The `run_command` and
`read_file` tools in the vulnerable server **do not actually execute or read**
— they return a stub — so the lab is safe to run; what the checks flag is the
exposed capability/metadata and (for SSRF) a real fetch limited to the
scanner's own loopback canary. Never expose these servers to untrusted
networks.
