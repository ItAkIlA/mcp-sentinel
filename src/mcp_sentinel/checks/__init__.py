"""Security check modules.

Importing this package registers all built-in checks with the global
registry (see :mod:`mcp_sentinel.registry`).
"""

from mcp_sentinel.checks import (  # noqa: F401
    auth,
    discovery,
    excessive_permissions,
    prompt_injection,
    sensitive_data,
    ssrf,
    tool_injection,
    tool_poisoning,
    transport,
)

__all__ = [
    "auth",
    "discovery",
    "excessive_permissions",
    "prompt_injection",
    "sensitive_data",
    "ssrf",
    "tool_injection",
    "tool_poisoning",
    "transport",
]
