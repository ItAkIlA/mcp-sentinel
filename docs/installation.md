# Installation

## Requirements

- Python 3.12+
- No system dependencies; pure-Python runtime (`typer`, `rich`, `pydantic`,
  `jinja2`).

## From source (recommended for the lab)

```bash
git clone https://github.com/ItAkIlA/mcp-sentinel.git
cd mcp-sentinel
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

This installs the `mcp-sentinel` console script and the dev tooling
(`pytest`, `ruff`, `mypy`). The lab servers live in `lab/` at the repo root;
the `mcp-sentinel lab` command locates them automatically from a source
checkout.

Verify:

```bash
mcp-sentinel --version
mcp-sentinel list-checks
pytest
```

## Runtime-only install

```bash
pip install -e .          # without the [dev] extras
```

## Docker lab

Run the intentionally vulnerable lab in a container (loopback-published):

```bash
cd lab
docker compose up vulnerable      # or: poisoned | secure
# server is on http://127.0.0.1:9100/mcp
```

Then scan from the host:

```bash
mcp-sentinel scan --url http://127.0.0.1:9100/mcp --authorized \
    --allow-active-tool fetch_url --allow-active-tool echo
```

See [lab/README.md](../lab/README.md) for details and the safety notes.

## Troubleshooting

- **`No module named mcp_sentinel`** when using `python -m mcp_sentinel`
  without installing: run from the repo root with `PYTHONPATH=src`, or
  `pip install -e .`.
- **`Lab servers not found`**: the `lab/` directory must be present; run from
  a source checkout.
