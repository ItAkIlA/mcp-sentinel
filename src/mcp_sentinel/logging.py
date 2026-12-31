"""Structured logging setup for MCP Sentinel.

Uses the stdlib logging module with a Rich handler when available so that
console output is readable, while remaining a plain logger that can be
redirected to files or JSON lines by callers.
"""

from __future__ import annotations

import logging
import os

_CONFIGURED = False


def printable(text: object) -> str:
    """``text`` with every control character shown as an escape sequence.

    Tool names, titles and errors come from the server under test. Printed raw,
    an escape sequence or a line break in one of them could hide or forge lines
    of the output.
    """
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode()
                   for c in str(text))


class _PrintableFormatter(logging.Formatter):
    def formatMessage(self, record: logging.LogRecord) -> str:  # noqa: N802 - stdlib name
        record.message = printable(record.message)
        return super().formatMessage(record)


def configure_logging(level: str | int = "INFO") -> None:
    """Configure the root ``mcp_sentinel`` logger exactly once.

    Parameters
    ----------
    level:
        A logging level name (``"DEBUG"``) or numeric level.
    """
    global _CONFIGURED
    if _CONFIGURED:
        return

    if isinstance(level, str):
        level = logging.getLevelName(level.upper())

    logger = logging.getLogger("mcp_sentinel")
    logger.setLevel(level)
    logger.propagate = False

    handler: logging.Handler
    try:  # Prefer Rich for human-friendly console output.
        from rich.console import Console
        from rich.logging import RichHandler

        # Log to stderr so stdout stays clean for report output / piping.
        handler = RichHandler(
            console=Console(stderr=True), rich_tracebacks=True, show_path=False, markup=False
        )
        handler.setFormatter(_PrintableFormatter("%(message)s", datefmt="[%X]"))
    except Exception:  # pragma: no cover - fallback path
        import sys

        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(
            _PrintableFormatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
        )

    logger.addHandler(handler)
    _CONFIGURED = True


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a child logger under the ``mcp_sentinel`` namespace."""
    if not _CONFIGURED:
        configure_logging(os.environ.get("MCP_SENTINEL_LOG_LEVEL", "INFO"))
    if name:
        return logging.getLogger(f"mcp_sentinel.{name}")
    return logging.getLogger("mcp_sentinel")
