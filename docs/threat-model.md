# Threat model

This document frames *what* MCP Sentinel tests and *why*. It follows a
lightweight STRIDE-adjacent approach adapted to MCP.

## System under test

An **MCP server** exposes `tools`, `resources`, and `prompts` to an **MCP
client** embedded in an **LLM agent**. The agent pulls server-provided
metadata and data into the model's context and may invoke tools on the user's
behalf.

```
   user ──▶ LLM agent ──(MCP client)──▶ MCP server ──▶ backend systems
                  ▲                          │
                  └────── tool results / resources / instructions
```

## Trust boundaries

1. **Server metadata → model context.** Tool descriptions, prompt templates,
   and server `instructions` are injected into the model's context as if
   trusted. A malicious/compromised server controls this text.
2. **Tool output → model context.** Tool results flow back into context;
   attacker-influenced output becomes model input.
3. **Agent → backend.** Tools act on backend systems (files, networks,
   shells, databases) with the server's privileges.
4. **Client → server.** Transport authentication and authorization decide who
   may enumerate and invoke tools.

## Assets

- Confidentiality of user data, credentials, and internal resources.
- Integrity of agent behaviour (the agent should follow the user, not the
  server's hidden instructions).
- Availability/integrity of backend systems reachable through tools.

## Adversaries

- **Malicious MCP server** (primary): a server deliberately built to
  manipulate agents (tool poisoning, stored injection, data exfiltration).
- **Compromised/benign-but-insecure server**: leaks secrets, exposes dangerous
  tools, lacks auth, or is vulnerable to SSRF.
- **Network attacker**: reaches an unauthenticated MCP endpoint.

## Threats → checks mapping

| # | Threat | STRIDE | Check | Confidence it can reach |
|---|---|---|---|---|
| T1 | Poisoned tool/prompt metadata steers the agent | Tampering / EoP | `tool_poisoning.static` | FIRM |
| T2 | Stored injection in resources/prompts | Tampering | `prompt_injection.indirect` | FIRM |
| T3 | Reflected input becomes model instructions | Tampering | `prompt_injection.direct` | CONFIRMED |
| T4 | Over-privileged tools widen blast radius | Elevation of Privilege | `excessive_permissions.capability` | FIRM |
| T5 | Secrets/PII exposed to the agent | Information Disclosure | `sensitive_data.exposure` | FIRM |
| T6 | Server coerced into outbound requests | Spoofing / Info Disclosure | `ssrf.oob_callback` | CONFIRMED |
| T7 | Missing/broken authentication | Spoofing / EoP | `auth.enforcement` | CONFIRMED / FIRM |
| — | Unknown attack surface | — | `discovery.enumerate` | CONFIRMED (inventory) |

`CONFIRMED` findings are produced only when the framework observed the
vulnerable behaviour directly (reflection seen, OOB callback fired, protected
data returned without credentials). A probe that merely errors (timeout, 5xx,
rate limit) proves nothing and is reported as inconclusive (`TENTATIVE`, info).
Everything else is `FIRM`/`TENTATIVE`
evidence for review.

## Out of scope

- Whether a specific downstream LLM *obeys* an injected instruction (agent
  dependent).
- Fully blind SSRF with no observable callback.
- Cross-principal authorization, token scope/lifetime, and network-layer auth.
- Denial of service and fuzzing of the server implementation.
- The security of the transport's TLS configuration.

## Safety invariants

- Active checks never run against a target not marked `authorized`.
- Active checks call only the tools the operator named (`--allow-active-tool`).
  By default that is none. Names must match exactly and there is no wildcard. A
  name is all the operator approves: the server decides what is behind it, and
  can change that between a dry run and a scan.
- Active checks never invoke tools, named or not, whose name or description
  suggests a side effect (write/delete/commit/move/send/pay/...), or whose MCP annotations
  declare one (`readOnlyHint: false` or `destructiveHint: true`). A
  `readOnlyHint: true` claim is never used to clear a tool. All checks share one
  filter (`checks/safety.py`), which splits names into words, so `delete_file`,
  `deleteFile` and `delete-file` are treated alike. It is a heuristic over
  server-supplied metadata: a tool that hides what it does in its name,
  description and annotations passes it, and is then only stopped by not being
  named.
- Every tool call goes through one gate, `CheckContext.call_tool`, which applies
  the rules above and records the call, or the refusal, in the report. A test
  fails if a check reaches the client by another way.
- A dry run sends only the enumeration requests a passive scan also sends.
- `prompt_injection.direct` additionally avoids command-executing tools
  (exec/shell/run/...). `tool_injection.probe` does probe those once named, with
  non-destructive payloads, because they are what it tests.
- The SSRF check only directs tools at its own loopback canary; it never
  targets third-party or internal infrastructure.
- Auth probing is limited to read-only methods (`tools/list`).
- The operator's own credentials (tokens, headers, OAuth secret, credentials in
  the URL or stdio command) are removed from reports and console output.
- Text supplied by the server is printed literally: no markup, and control
  characters escaped, so it cannot hide or forge lines of the output.
