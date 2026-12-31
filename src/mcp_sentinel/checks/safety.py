"""Decide which tools active checks may invoke.

Single source of truth for the safety invariants on tool calls (see
docs/threat-model.md), applied by ``CheckContext`` to every call an active
check makes. A tool is called only if both hold:

1. the operator named it (``--allow-active-tool``). The default is no tool.
2. its metadata does not suggest a side effect. Naming a tool never overrides
   this filter, which the rest of this module implements.

Names are split into words first (``delete_file``, ``deleteFile`` and
``delete-file`` all contain ``delete``). A plain ``\\b`` regex is not enough:
``_`` is a word character, so ``\\bdelete\\b`` does not match ``delete_file``.

A tool is also skipped when its MCP annotations say it changes something
(``readOnlyHint: false`` or ``destructiveHint: true``). The opposite claim is
ignored: the server writes it, so ``readOnlyHint: true`` never clears a tool
whose name or description suggests a side effect.

The match is deliberately conservative: a skipped harmless tool costs
coverage, whereas a wrongly invoked one can destroy data. It is still a
heuristic on server-supplied metadata, so it cannot recognise a tool whose
name, description and annotations all hide what it does.
"""

from __future__ import annotations

import re
from collections.abc import Collection

from mcp_sentinel.logging import get_logger
from mcp_sentinel.mcp.types import Tool
from mcp_sentinel.models import Refusal

log = get_logger("checks.safety")

# Acronym runs, capitalised words and lowercase words; everything else separates.
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")


def tokens(*parts: str) -> set[str]:
    """Lowercase word tokens across ``parts``.

    Splits snake_case, kebab-case and camelCase: ``delete_file``, ``deleteFile``
    and ``delete-file`` all yield ``{"delete", "file"}``. This is the single
    source of truth for breaking an identifier into the words it is made of, so
    every check that reasons about what a tool *name* means shares one notion of
    it (a word-boundary regex cannot, because ``_`` is itself a word character).
    """
    out: set[str] = set()
    for part in parts:
        out.update(match.lower() for match in _WORD.findall(part))
    return out


# Verbs with their inflections, matched against one whole lowercase word. The
# public groups are also what ``excessive_permissions`` reports on, so a verb
# added here reaches both the filter and the report.
WRITE_VERBS = r"write|writes|writing|wrote|written"
DESTRUCTIVE_VERBS = (
    r"delet(e|es|ed|ing|ion)|remov(e|es|ed|ing|al)|drop(s|ped|ping)?|unlink(s|ed|ing)?|"
    r"destroy(s|ed|ing)?|truncat(e|es|ed|ing)|eras(e|es|ed|ing)|wip(e|es|ed|ing)|"
    rf"purg(e|es|ed|ing)|over({WRITE_VERBS})"
)
EXECUTION_VERBS = r"exec(s|ute|utes|uted|uting)?|run(s|ning)?"
COMMAND_WORDS = r"shells?|commands?|cmds?"

_SIDE_EFFECT = re.compile(
    rf"{DESTRUCTIVE_VERBS}|{WRITE_VERBS}|"
    r"sends?|sending|sent|e?mail(s|ed|ing)?|pay(s|ing|ment|ments)?|paid|"
    r"transfer(s|red|ring)?|purchas(e|es|ed|ing)|buy(s|ing)?|publish(es|ed|ing)?|"
    r"post(s|ed|ing)?|reset(s|ting)?|revok(e|es|ed|ing)|disabl(e|es|ed|ing)|"
    r"updat(e|es|ed|ing)|creat(e|es|ed|ing)|modif(y|ies|ied|ying)"
)
_EXECUTION = re.compile(rf"{EXECUTION_VERBS}|{COMMAND_WORDS}")

# Words that announce a change when they appear in a tool *name* (``git_commit``,
# ``move_file``) but are everyday words in a description ("shows the commit log",
# "a set of files"), so they are looked up in the name only. Base forms only:
# ``list_commits`` and ``get_settings`` stay eligible.
_NAME_SIDE_EFFECT = re.compile(
    r"add|amend|append|apply|approve|archive|assign|book|cancel|checkout|clean|clear|"
    r"close|commit|copy|deploy|edit|enable|flush|grant|import|insert|install|invite|"
    r"kill|lock|merge|migrate|move|notify|order|patch|pin|push|put|rebase|rebuild|"
    r"register|reject|rename|replace|reply|restart|restore|revert|save|schedule|set|"
    r"share|start|stash|stop|store|submit|subscribe|swap|sync|terminate|toggle|"
    r"trigger|uninstall|unlock|unsubscribe|upload|upsert"
)

# Verbs unambiguous enough to match as a prefix of an unseparated name such as
# "deletefile". Short ones (post, pay, run, ...) are excluded: they would block
# "postgres", "payload" or "runtime".
_NAME_PREFIX = re.compile(
    r"(delete|remove|destroy|truncate|unlink|erase|purge|overwrite|write|send|"
    r"transfer|purchase|publish|revoke|disable|update|create|modify|rename|insert|"
    r"upload|uninstall)"
)


def _mentions(tool: Tool, pattern: re.Pattern[str]) -> bool:
    return any(pattern.fullmatch(word) for word in tokens(tool.name, tool.description))


def _declares_side_effects(tool: Tool) -> bool:
    """True if the server itself says so. Silence or a "safe" claim proves nothing."""
    hints = tool.annotations
    return hints.get("readOnlyHint") is False or hints.get("destructiveHint") is True


def has_side_effects(tool: Tool) -> bool:
    """True if the metadata suggests the tool changes state or contacts someone."""
    if (
        _declares_side_effects(tool)
        or _NAME_PREFIX.match(tool.name.lower())
        or any(_NAME_SIDE_EFFECT.fullmatch(word) for word in tokens(tool.name))
        or _mentions(tool, _SIDE_EFFECT)
    ):
        log.info("not probing tool '%s': metadata suggests a side effect", tool.name)
        return True
    return False


def executes_code(tool: Tool) -> bool:
    """True if the metadata suggests the tool runs commands or code."""
    return _mentions(tool, _EXECUTION)


def refusal(tool: Tool, allowed: Collection[str], *, avoid_execution: bool = False) -> Refusal | None:
    """Why active checks must not call ``tool``, or None if they may.

    The filter is consulted first, so an operator is never told to allow a tool
    that would still be refused afterwards.
    """
    if has_side_effects(tool):
        return Refusal.SIDE_EFFECT
    if avoid_execution and executes_code(tool):
        return Refusal.RUNS_COMMANDS
    if tool.name not in allowed:
        return Refusal.NOT_ALLOWED
    return None
