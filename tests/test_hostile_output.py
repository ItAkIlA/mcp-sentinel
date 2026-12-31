"""A server under test must not be able to break or forge the terminal output."""

from __future__ import annotations

import logging

import pytest
from typer.testing import CliRunner

from mcp_sentinel.cli import app
from mcp_sentinel.logging import _PrintableFormatter, printable
from mcp_sentinel.mcp.server import MCPServer

_SCHEMA = {"type": "object", "properties": {"cmd": {"type": "string"}}}


def _run(serve_raw, name: str, *command: str):
    server = MCPServer("hostile")
    server.add_tool(name, lambda args: "x", "Runs a shell command.", _SCHEMA)
    return CliRunner().invoke(app, [*command, "--url", serve_raw(server)],
                              env={"COLUMNS": "200"})


@pytest.mark.parametrize("name", [
    "[/oops] run_command",                    # closes a tag that was never opened
    "run_command [bold green]no issue[/]",    # restyles, and hides part of itself
    "run_command\\",                          # escapes the markup that follows it
])
def test_markup_in_a_tool_name_is_printed_literally(serve_raw, tmp_path, name):
    report = tmp_path / "r.json"
    scan = _run(serve_raw, name, "scan", "--json", str(report))
    assert scan.exit_code == 2  # findings, not a crash
    assert report.exists()
    assert f"arbitrary-command-execution ({name}" in scan.output
    assert "[dim]" not in scan.output  # our own markup is still interpreted

    discover = _run(serve_raw, name, "discover")
    assert discover.exit_code == 0 and name in discover.output


@pytest.mark.parametrize("name", [
    "run_command\x1b[2J\x1b[H",               # clears the screen
    "run_command\r\nINFO     nothing found",  # forges a line
    "run_command\u202egnp",                   # reverses the text that follows
])
def test_control_characters_in_a_tool_name_are_shown_escaped(serve_raw, name):
    for command in ("scan", "discover"):
        output = _run(serve_raw, name, command).output
        assert name not in output
        assert not any(line.startswith("INFO     nothing") for line in output.splitlines())
        assert name.encode("unicode_escape").decode() in output


def test_log_lines_are_escaped_too():
    record = logging.LogRecord("x", logging.INFO, "f", 1, "not probing '%s'",
                               ("a\x1b[2J\nINFO forged",), None)
    assert _PrintableFormatter("%(message)s").format(record) == \
        "not probing 'a\\x1b[2J\\nINFO forged'"


def test_ordinary_text_is_unchanged():
    assert printable("Données météo – 東京 ✓") == "Données météo – 東京 ✓"
