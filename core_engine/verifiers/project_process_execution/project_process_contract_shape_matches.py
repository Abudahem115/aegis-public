"""Strict recursive runtime-shape comparison for retained evidence."""

from dataclasses import fields, is_dataclass
from typing import cast


def project_process_contract_shape_matches(value: object, expected: object) -> bool:
    """Reject bool/int and StrEnum/string equality aliases recursively."""

    if type(value) is not type(expected):
        return False
    if is_dataclass(expected) and not isinstance(expected, type):
        return all(
            project_process_contract_shape_matches(
                getattr(value, field.name),
                getattr(expected, field.name),
            )
            for field in fields(expected)
        )
    if isinstance(expected, tuple) and isinstance(value, tuple):
        actual_items = cast(tuple[object, ...], value)
        expected_items = cast(tuple[object, ...], expected)
        return len(actual_items) == len(expected_items) and all(
            project_process_contract_shape_matches(actual, reference)
            for actual, reference in zip(actual_items, expected_items, strict=True)
        )
    return True
