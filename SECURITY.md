# Security Policy

## Authorized use

MCP Sentinel is an offensive-security tool. It is intended for testing MCP
servers that **you own or have explicit, written authorization to test.**

- Active (intrusive) checks run only against targets explicitly marked
  `authorized` (the `--authorized` flag / `"authorized": true` in config), and
  call only the tools you name (`--allow-active-tool`).
- Running active checks against systems you do not own or are not authorized
  to test may be illegal. You are responsible for your use of this tool.

The project ships a self-contained, loopback-only lab (`lab/`) so you can
learn and test the framework without touching third-party systems.

## Safe by design

- The engine refuses to run active checks on unauthorized targets.
- No tool is called unless the operator named it, and tools that look
  side-effecting are not called even then.
- `--dry-run` shows every tool call a scan would send, without sending any, and
  reports list every call that was sent.
- The active prompt-injection check uses only harmless echo canaries.
- The SSRF check only directs tools at its own loopback canary.
- Auth probing is limited to read-only methods.
- Secrets detected during scanning are redacted in findings.

## Reporting a vulnerability in MCP Sentinel

If you find a security issue in MCP Sentinel itself (for example, a way for a
malicious target to achieve code execution on the scanning host, or a check
that violates a safety invariant):

1. **Do not** open a public issue.
2. Use GitHub's private vulnerability reporting (Security ▸ Report a
   vulnerability) on this repository, or contact the maintainer privately.
3. Include a description, affected version/commit, and reproduction steps.

We aim to acknowledge reports within a few days and to coordinate disclosure.

## Handling of scan data

Reports may contain sensitive findings (redacted secrets, internal hostnames,
PII indicators). Treat generated `report.json` / `report.html` files as
sensitive and store them accordingly. The `.gitignore` excludes `reports/` and
`*.local.*` outputs by default.
