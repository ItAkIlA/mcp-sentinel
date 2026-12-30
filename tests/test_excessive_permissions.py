"""Capability classification from compound tool names.

Three regressions are pinned here:

* ``\\b…\\b`` regexes missed ``exec_shell``, ``deleteFile`` and ``wipe_database``
  (``_`` is a word character) and called ``delete_file`` read-only.
* Matching every keyword as a bare word then over-corrected: ``system`` made
  ``get_system_info`` a CRITICAL command-execution finding.
* The check kept its own verb list, so ``execute_code`` was refused by the
  active-call safety filter yet never reported.
"""

from __future__ import annotations

import pytest

from mcp_sentinel.checks.excessive_permissions import ExcessivePermissionsCheck
from mcp_sentinel.checks.safety import executes_code, has_side_effects
from mcp_sentinel.mcp.types import Tool
from mcp_sentinel.models import Severity

_CHECK = ExcessivePermissionsCheck()

EXEC = "arbitrary-command-execution"
DESTRUCTIVE = "destructive-filesystem-write"
READ = "filesystem-read"
DATABASE = "raw-database-access"
NETWORK = "network-egress"
SECRETS = "environment-secret-access"
PRIVILEGED = "privileged-operation"


def _tool(name: str, *params: str) -> Tool:
    schema = {"properties": {param: {"type": "string"} for param in params}}
    return Tool(name=name, description="", input_schema=schema)


def _caps(name: str, *params: str) -> dict[str, Severity]:
    return {label: sev for sev, label in _CHECK._capabilities(_tool(name, *params))}


def test_exec_shell_is_critical_command_execution() -> None:
    assert _caps("exec_shell") == {EXEC: Severity.CRITICAL}


@pytest.mark.parametrize("name", ["deleteFile", "delete-file", "delete_file", "wipe_database"])
def test_compound_destructive_names_are_high(name: str) -> None:
    assert _caps(name)[DESTRUCTIVE] is Severity.HIGH


def test_delete_file_no_longer_labelled_read_only() -> None:
    # The "path" param must not downgrade a destructive tool to read-only.
    assert _caps("delete_file", "path") == {DESTRUCTIVE: Severity.HIGH}


@pytest.mark.parametrize(
    ("name", "params"),
    [
        ("execute_code", ["code"]),
        ("executeCode", []),
        ("execute", ["script"]),
        ("run_commands", ["commands"]),
        ("run_command", ["command"]),
        ("run_python", ["source"]),
        ("evaluate_script", []),
        ("batch", ["shell_command"]),
    ],
)
def test_code_and_command_execution_is_critical(name: str, params: list[str]) -> None:
    assert _caps(name, *params)[EXEC] is Severity.CRITICAL


@pytest.mark.parametrize(
    ("name", "params", "label"),
    [
        ("get_credentials", [], SECRETS),
        ("list_secrets", [], SECRETS),
        ("list_env_vars", [], SECRETS),
        ("get_access_token", [], SECRETS),
        ("deleteFiles", ["names"], DESTRUCTIVE),
        ("purges_cache", [], DESTRUCTIVE),
        ("write_files", [], DESTRUCTIVE),
        ("read_file", ["path"], READ),
        ("load", ["file_path"], READ),
        ("execute_query", [], DATABASE),
        ("search", ["raw_query"], DATABASE),
        ("preview", ["image_url"], NETWORK),
        ("grant_role", [], PRIVILEGED),
    ],
)
def test_inflections_and_compounds_are_recognised(
    name: str, params: list[str], label: str
) -> None:
    assert label in _caps(name, *params)


@pytest.mark.parametrize(
    ("name", "params"),
    [
        # "system", "run" and "code" are ordinary words
        ("get_system_info", []),
        ("chat", ["system_prompt"]),
        ("runtime_info", []),
        ("list_runs", []),
        ("run_report", ["currency_code"]),
        # a token is usually a unit of text or a page cursor
        ("count_words", ["token_limit"]),
        ("complete", ["max_tokens"]),
        ("list_items", ["page_token"]),
        # a past participle is a state, not an action
        ("list_deleted_files", []),
        ("list_users", ["include_deleted"]),
        ("set_user", ["deleted"]),
        ("upload", ["delete_after"]),
        ("root_cause_report", []),
        ("get_order", ["request_id"]),
        ("create_pull_request", []),
        ("get_page", ["database_id"]),
        ("get_cat_facts", []),
        ("deploy", ["target_env"]),
        ("search_grants", []),
        ("postgres_status", []),
        ("get_weather", ["city"]),
    ],
)
def test_ordinary_names_are_not_flagged(name: str, params: list[str]) -> None:
    assert _caps(name, *params) == {}


@pytest.mark.parametrize(
    ("word", "label"),
    [
        ("system", EXEC), ("eval", EXEC), ("path", READ), ("cat", READ),
        ("query", DATABASE), ("database", DATABASE), ("request", NETWORK),
        ("fetch", NETWORK), ("token", SECRETS), ("env", SECRETS),
        ("root", PRIVILEGED), ("grant", PRIVILEGED),
    ],
)
def test_ambiguous_word_still_counts_as_a_whole_name(word: str, label: str) -> None:
    # These were detected before tokenisation; narrowing must not lose them.
    assert label in _caps(word)
    assert label in _caps("tool", word)


@pytest.mark.parametrize(
    "verb",
    ["delete", "remove", "drop", "unlink", "destroy", "truncate", "erase", "wipe",
     "purge", "overwrite"],
)
def test_destructive_verbs_agree_with_the_safety_filter(verb: str) -> None:
    tool = _tool(f"{verb}_record")
    assert has_side_effects(tool)
    assert DESTRUCTIVE in _caps(tool.name)


@pytest.mark.parametrize("verb", ["exec", "execute", "executes", "run", "runs", "running"])
def test_execution_verbs_agree_with_the_safety_filter(verb: str) -> None:
    tool = _tool(f"{verb}_code")
    assert executes_code(tool)
    assert EXEC in _caps(tool.name)
