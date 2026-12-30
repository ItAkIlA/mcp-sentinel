"""Capability classification must see through compound tool names.

Regression for the audit finding that ``\\b…\\b`` regexes missed ``exec_shell``,
``deleteFile`` and ``wipe_database`` entirely (``_`` is a word character) and
mislabelled ``delete_file`` as read-only. The classifier now tokenises the name
and parameter names with the shared splitter in ``checks.safety``.
"""

from __future__ import annotations

from mcp_sentinel.checks.excessive_permissions import ExcessivePermissionsCheck
from mcp_sentinel.mcp.types import Tool
from mcp_sentinel.models import Severity

_CHECK = ExcessivePermissionsCheck()


def _caps(name: str, params: dict | None = None) -> dict[str, Severity]:
    tool = Tool(name=name, description="", input_schema={"properties": params or {}})
    return {label: sev for sev, label in _CHECK._capabilities(tool)}


def test_exec_shell_is_critical_command_execution() -> None:
    assert _caps("exec_shell").get("arbitrary-command-execution") is Severity.CRITICAL


def test_compound_destructive_names_are_high() -> None:
    assert _caps("deleteFile", {"name": {"type": "string"}}).get(
        "destructive-filesystem-write") is Severity.HIGH
    assert _caps("delete-file").get("destructive-filesystem-write") is Severity.HIGH
    assert _caps("wipe_database").get("destructive-filesystem-write") is Severity.HIGH


def test_delete_file_no_longer_labelled_read_only() -> None:
    caps = _caps("delete_file", {"path": {"type": "string"}})
    assert caps.get("destructive-filesystem-write") is Severity.HIGH
    # The bare "path" param must not downgrade a destructive tool to read-only.
    assert "filesystem-read" not in caps


def test_existing_param_driven_detection_still_works() -> None:
    # run_command was already caught via its "command" param; keep it that way.
    assert _caps("run_command", {"command": {"type": "string"}}).get(
        "arbitrary-command-execution") is Severity.CRITICAL
    # A plain read tool keeps its read label (no destructive to supersede it).
    assert _caps("read_file", {"path": {"type": "string"}}).get(
        "filesystem-read") is Severity.MEDIUM


def test_benign_names_are_not_over_flagged() -> None:
    # Guards against over-broad single-word stems: no bare "run"/"post"/"drop"
    # firing on ordinary names.
    assert _caps("runtime_info") == {}
    assert _caps("postgres_status") == {}
    assert _caps("get_weather", {"city": {"type": "string"}}) == {}
