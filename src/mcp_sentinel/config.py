"""Loading scan targets from config files.

A config file is JSON describing one target or a list of targets, e.g.::

    {
      "name": "local-lab",
      "transport": "http",
      "url": "http://127.0.0.1:9100/mcp",
      "authorized": true
    }

Keeping config as JSON avoids a YAML dependency while remaining easy to author
and diff. All load failures are raised as :class:`ConfigError` with a readable
message so the CLI can present them cleanly instead of a traceback.
"""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import ValidationError

from mcp_sentinel.models import Target


class ConfigError(Exception):
    """A config file could not be read, parsed, or validated."""


def load_targets(path: str | Path) -> list[Target]:
    path = Path(path)
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError as e:
        raise ConfigError(f"config file not found: {path}") from e
    except OSError as e:
        raise ConfigError(f"could not read config file {path}: {e}") from e

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ConfigError(f"invalid JSON in {path}: {e}") from e

    if isinstance(data, dict) and "targets" in data:
        data = data["targets"]

    try:
        if isinstance(data, dict):
            return [Target.model_validate(data)]
        if isinstance(data, list):
            return [Target.model_validate(t) for t in data]
    except ValidationError as e:
        raise ConfigError(f"invalid target definition in {path}:\n{e}") from e

    raise ConfigError(
        f"{path}: config must be a target object or a list of targets "
        f"(got {type(data).__name__})"
    )
