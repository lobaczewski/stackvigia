"""Defensive static values and nested attribute access."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, TypeAlias


class ValueState(StrEnum):
    """Static knowledge available for a configuration value."""

    MISSING = "missing"
    CONCRETE = "concrete"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True, slots=True)
class StaticValue:
    """A value whose concrete and unresolved states cannot be confused."""

    state: ValueState
    value: Any = None


AttributePart: TypeAlias = str | int


class AttributeView:
    """Read-only nested access that distinguishes malformed paths from absence."""

    __slots__ = ("_attributes",)

    def __init__(self, attributes: Mapping[str, Any]) -> None:
        self._attributes = attributes

    def at(self, *path: AttributePart, terraform: bool = False) -> StaticValue | None:
        """Return a static value, or None when a path has an unsupported shape."""

        current: Any = self._attributes
        for part in path:
            if isinstance(part, str):
                if not isinstance(current, Mapping):
                    return None
                if part not in current:
                    return StaticValue(ValueState.MISSING)
                current = current[part]
                continue

            if not _is_sequence(current) or part < 0 or part >= len(current):
                return None
            current = current[part]

        if terraform and is_unresolved_expression(current):
            return StaticValue(ValueState.UNRESOLVED)
        return StaticValue(ValueState.CONCRETE, current)


def is_unresolved_expression(value: Any) -> bool:
    """Recognize unescaped HCL template openers without evaluating the value."""

    if not isinstance(value, str):
        return False

    for index, character in enumerate(value):
        if character != "{" or index == 0:
            continue
        marker = value[index - 1]
        if marker not in {"$", "%"}:
            continue
        marker_count = 0
        cursor = index - 1
        while cursor >= 0 and value[cursor] == marker:
            marker_count += 1
            cursor -= 1
        if marker_count % 2 == 1:
            return True
    return False


def _is_sequence(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(
        value, str | bytes | bytearray
    )
