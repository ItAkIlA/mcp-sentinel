"""Global registry of security checks.

Checks register themselves via :func:`register`. The engine and CLI query the
registry to enumerate, filter, and instantiate checks. Importing
:mod:`mcp_sentinel.checks` triggers registration of all built-ins.
"""

from __future__ import annotations

from mcp_sentinel.checks.base import Check

_REGISTRY: dict[str, type[Check]] = {}


def register(cls: type[Check]) -> type[Check]:
    """Class decorator registering a check by its ``id``."""
    cid = getattr(cls, "id", None)
    if not cid:
        raise ValueError(f"{cls.__name__} must define a non-empty 'id'")
    if cid in _REGISTRY and _REGISTRY[cid] is not cls:
        raise ValueError(f"duplicate check id: {cid}")
    _REGISTRY[cid] = cls
    return cls


def all_checks() -> list[type[Check]]:
    return sorted(_REGISTRY.values(), key=lambda c: c.id)


def get_check(check_id: str) -> type[Check]:
    return _REGISTRY[check_id]


def instantiate(
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    passive_only: bool = False,
) -> list[Check]:
    """Instantiate the selected checks.

    Parameters
    ----------
    include:
        If given, only these check ids (or category names) are selected.
    exclude:
        Check ids (or category names) to drop.
    passive_only:
        Drop active (intrusive) checks regardless of selection.
    """
    inc: set[str] | None = set(include) if include else None
    exc: set[str] = set(exclude or [])
    selected: list[Check] = []
    for cls in all_checks():
        cat = cls.category.value
        if inc is not None and cls.id not in inc and cat not in inc:
            continue
        if cls.id in exc or cat in exc:
            continue
        if not cls.default_enabled and not (inc is not None and (cls.id in inc or cat in inc)):
            continue
        inst = cls()
        if passive_only and inst.active:
            continue
        selected.append(inst)
    return selected
