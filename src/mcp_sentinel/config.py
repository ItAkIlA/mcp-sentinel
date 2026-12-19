"""Loading scan targets from config files.

A config file is JSON describing one target or a list of targets, e.g.::

    {
      "name": "local-lab",
      "transport": "http",
      "url": "http://127.0.0.1:9100/mcp",
      "authorized": true
    }

Keeping config as JSON avoids a YAML dependency while remaining easy to author
and diff.
"""

from __future__ import annotations

import json
from pathlib import Path

from mcp_sentinel.models import Target


def load_targets(path: str | Path) -> list[Target]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and "targets" in data:
        data = data["targets"]
    if isinstance(data, dict):
        return [Target.model_validate(data)]
    if isinstance(data, list):
        return [Target.model_validate(t) for t in data]
    raise ValueError("config must be a target object or a list of targets")
