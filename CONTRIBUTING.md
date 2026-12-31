# Contributing to MCP Sentinel

Thanks for your interest in improving MCP Sentinel. Contributions of checks,
lab targets, docs, and bug fixes are welcome.

## Ground rules

- **Authorized testing only.** Any contribution that performs active testing
  must respect the authorization gate and the safety invariants in
  [docs/threat-model.md](docs/threat-model.md). Never add a check that can act
  against a target that is not marked `authorized`.
- **No real exploits against third parties.** Lab targets must be
  self-contained and loopback-only. Do not add payloads that attack external
  systems.
- **Honesty about detection.** Every check documents what it detects *and
  cannot detect*. No fabricated results, no placeholder implementations
  presented as complete.

## Dev setup

```bash
pip install -e ".[dev]"
pytest
ruff check .
mypy src
```

## Adding a check

1. Create `src/mcp_sentinel/checks/<name>.py` with a `Check` subclass
   decorated with `@register` (see [docs/architecture.md](docs/architecture.md)).
2. Set `active = True` if it sends crafted inputs or extra requests. If it calls
   tools, set `calls_tools = True` and call them with `ctx.call_tool` only;
   otherwise describe what it sends in `active_requests`.
3. Document detection limits in the module docstring and `description`.
4. Import the module in `src/mcp_sentinel/checks/__init__.py`.
5. Add tests in `tests/` that run it against a lab target — **both** a
   vulnerable case (must fire) and a clean case (must not false-positive).
6. If it needs a new vulnerable behaviour, add it to a lab server under
   `lab/servers/`.

## Pull requests

- Keep PRs focused; one check or fix per PR where possible.
- Ensure `pytest`, `ruff check .`, and `mypy src` pass.
- Update `README.md` (the checks table) and docs when behaviour changes.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Please do not open public issues for
vulnerabilities in MCP Sentinel itself.
