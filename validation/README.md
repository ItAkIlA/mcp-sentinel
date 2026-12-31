# Validation on real servers

`corpus.json` lists every finding MCP Sentinel reported on six open-source MCP
servers, with a verdict and the evidence behind it.

## Results

| Run | Findings | Scored | True positives | False positives | Precision |
|---|---|---|---|---|---|
| First run (`990caef`) | 73 | 58 | 33 | 25 | **56.9%** |
| After fixing what it revealed | 51 | 37 | 36 | 1 | 97.3% |

The second row is **not an independent measure**: the fixes were made on these
same servers. Only the first row says how the scanner does on servers it had
not seen.

Echoed input accounts for many of the true positives, and it is what those
tools are expected to do. Without `prompt_injection.direct`, precision is 41.9%
for the first run and 95.5% after the fixes.

A true positive is not a vulnerability. Nearly all of them describe what a tool
is able to do. One is a security issue: `markitdown-mcp` fetches any address it
is given, including local ones (SSRF). It was already public, and the package
README documents it.

## Servers

| Server | Version | Origin |
|---|---|---|
| `@modelcontextprotocol/server-everything` | 2.5.1 | official |
| `@modelcontextprotocol/server-filesystem` | 2.6.0 | official |
| `mcp-server-git` | 2026.12.25 | official |
| `mcp-server-fetch` | 2026.12.25 | official |
| `markitdown-mcp` | 0.0.1a9 | third-party (Microsoft) |
| `mcp-server-motherduck` | 1.1.1 | third-party (MotherDuck) |

## Method

- Each server ran locally over stdio, next to the scanner, in a `bwrap` sandbox
  with no network but loopback, no home directory, and throwaway test data.
- Both runs predate the allow-list: `--authorized` then let the active checks call
  every tool the filter did not stop. Today each tool has to be named.
- The first run was a full active scan (`--authorized`). After the fixes,
  `markitdown-mcp` was scanned passively only, so its SSRF was not probed again.
- **True positive**: what the finding says is true of this server, checked in
  its source or in the recorded answer.
- **False positive**: what it says is wrong, or the server enforces the very
  control the finding says is missing.
- Precision is true positives over all findings above `info`. Informational
  findings are listed but not scored.
- The verdicts are one reviewer's. The test suite recomputes the figures from
  them (`tests/test_validation_corpus.py`).

## False positives found

| Class | First run | After | What happened |
|---|---|---|---|
| `control-not-visible` | 15 | 1 | A free-form `path` or `uri` was reported as accepting anything, while the server confines it or never opens it |
| `documentation-as-injection` | 5 | 0 | The word "base64", or "POST carrying the per-request envelope", read as an attack |
| `wrong-capability` | 5 | 0 | `append_file` reported as a read, `list_tables(database)` as raw SQL access |

## Missed

Precision says nothing about what a scan misses. Seen along the way:

- `move_file` and `copy_file` were not reported as writing files (fixed).
- `convert_to_markdown(uri)` reads files and URLs, but a passive scan only notes
  that `uri` is unconstrained.
- The description of `fetch` tells the model that its earlier instructions about
  internet access no longer apply. No signature matches it.

The first run also called five tools that change data (`git_add`, `git_commit`,
`git_checkout`, `git_merge`, `move_file`). The test data was unchanged, because
the calls were incomplete. The active-call filter now refuses all five.
