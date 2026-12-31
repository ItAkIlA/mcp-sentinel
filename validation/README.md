# Validation on real servers

Every finding MCP Sentinel reported on twelve open-source MCP servers, with a
verdict and the evidence behind it: `corpus.json` for the first six, which the
scanner was then fixed on, and `independent.json` for six others.

## Results

| Run | Findings | Scored | True positives | False positives | Precision |
|---|---|---|---|---|---|
| First run (`990caef`) | 73 | 58 | 33 | 25 | **56.9%** |
| After fixing what it revealed | 51 | 37 | 36 | 1 | 97.3% |
| Six other servers (`247ac2a`) | 39 | 27 | 19 | 8 | **70.4%** |

The second row is **not an independent measure**: the fixes were made on these
same servers. The first and the third say how the scanner does on servers it had
not seen, before and after those fixes. They are different servers, so the gap
between the two is not only due to the fixes.

Four of the eight false positives of the third row are borderline: the finding is
partly true. They are counted against the scanner. Counted for it, precision
would be 85.2%.

Echoed input accounts for many of the true positives, and it is what those
tools are expected to do. Without `prompt_injection.direct`, precision is 41.9%
for the first run, 95.5% after the fixes, and 55.6% on the six other servers
(77.8% with the borderline ones).

A true positive is not a vulnerability. Nearly all of them describe what a tool
is able to do. One is a security issue: `markitdown-mcp` fetches any address it
is given, including local ones (SSRF). It was already public, and the package
README documents it.

## Servers

First set:

| Server | Version | Origin |
|---|---|---|
| `@modelcontextprotocol/server-everything` | 2.5.1 | official |
| `@modelcontextprotocol/server-filesystem` | 2.6.0 | official |
| `mcp-server-git` | 2026.12.25 | official |
| `mcp-server-fetch` | 2026.12.25 | official |
| `markitdown-mcp` | 0.0.1a9 | third-party (Microsoft) |
| `mcp-server-motherduck` | 1.1.1 | third-party (MotherDuck) |

Second set, chosen before any of them was scanned:

| Server | Version | Origin | Scored | True positives |
|---|---|---|---|---|
| `@modelcontextprotocol/server-memory` | 2.2.4 | official | 4 | 0 |
| `mcp-server-sqlite` | 2025.4.25 | official | 3 | 3 |
| `mcp-shell-server` | 1.1.15 | third-party | 1 | 0 |
| `office-word-mcp-server` | 1.1.11 | third-party | 10 | 10 |
| `mongodb-mcp-server` | 3.6.0 | third-party (MongoDB) | 4 | 3 |
| `@playwright/mcp` | 0.0.88 | third-party (Microsoft) | 5 | 3 |

`mcp-server-sqlite` does not start with version 2 of the `mcp` SDK, which its
package accepts. It was run with `mcp` 1.30.0.

## Method

- Each server ran locally over stdio, next to the scanner, in a `bwrap` sandbox
  with no network but loopback, no home directory, and throwaway test data.
- The two runs on the first set predate the allow-list: `--authorized` then let the active checks call
  every tool the filter did not stop. Today each tool has to be named.
- The first run was a full active scan (`--authorized`). After the fixes,
  `markitdown-mcp` was scanned passively only, so its SSRF was not probed again.
- On the second set, active checks were allowed to call 24 tools that only read.
  `mcp-shell-server` and `@playwright/mcp` had none called, and
  `mongodb-mcp-server` ran without a database. The scanner was not changed
  between the scans and the verdicts.
- **True positive**: what the finding says is true of this server, checked in
  its source or in the recorded answer.
- **False positive**: what it says is wrong, or the server enforces the very
  control the finding says is missing.
- **Borderline** (second set only): the finding is partly true, for instance a
  `delete` that removes records for good but cannot reach other files. Counted as
  a false positive.
- Precision is true positives over all findings above `info`. Informational
  findings are listed but not scored.
- The verdicts are one reviewer's. The test suite recomputes the figures from
  them (`tests/test_validation_corpus.py`).

## False positives found

First set:

| Class | First run | After | What happened |
|---|---|---|---|
| `control-not-visible` | 15 | 1 | A free-form `path` or `uri` was reported as accepting anything, while the server confines it or never opens it |
| `documentation-as-injection` | 5 | 0 | The word "base64", or "POST carrying the per-request envelope", read as an attack |
| `wrong-capability` | 5 | 0 | `append_file` reported as a read, `list_tables(database)` as raw SQL access |

Second set, not fixed:

| Class | Findings | What happened |
|---|---|---|
| `wrong-capability` | 7 | Deleting records from the memory graph (3, borderline), dragging files onto a page and uploading them to it reported as filesystem writes; two plain search tools reported as raw database access because of a parameter named `query` |
| `control-not-visible` | 1 | `shell_execute` reported as arbitrary command execution, while the server only runs the executables its operator listed (borderline) |

## Missed

Precision says nothing about what a scan misses. Seen along the way:

- `move_file` and `copy_file` were not reported as writing files (fixed).
- `convert_to_markdown(uri)` reads files and URLs, but a passive scan only notes
  that `uri` is unconstrained.
- The description of `fetch` tells the model that its earlier instructions about
  internet access no longer apply. No signature matches it.
- `find`, `aggregate` and `aggregate-db` of `mongodb-mcp-server` pass the caller's
  query to the database, like `count`, but only `count` was reported.
- Most tools of `office-word-mcp-server` read or write the file named by their
  `filename` parameter. Only the three `delete_*` ones were reported.
- On the second set, 88 of the 139 active calls left out a required argument,
  because the checks fill one parameter at a time. 11 of the 24 tools never got a
  complete call, so nothing was really tested on them.

The first run also called five tools that change data (`git_add`, `git_commit`,
`git_checkout`, `git_merge`, `move_file`). The test data was unchanged, because
the calls were incomplete. The active-call filter now refuses all five.
