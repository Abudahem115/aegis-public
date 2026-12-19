"""Exact runtime types defeat permissive StrEnum/string and bool/int equality."""

from dataclasses import fields, is_dataclass
from typing import cast


def code_control_contract_shape_matches(value: object, expected: object) -> bool:
    if type(value) is not type(expected):
        return False
    if is_dataclass(expected) and not isinstance(expected, type):
        return all(
            code_control_contract_shape_matches(
                getattr(value, field.name),
                getattr(expected, field.name),
            )
            for field in fields(expected)
        )
    if isinstance(expected, tuple) and isinstance(value, tuple):
        actual_items = cast(tuple[object, ...], value)
        expected_items = cast(tuple[object, ...], expected)
        return len(actual_items) == len(expected_items) and all(
            code_control_contract_shape_matches(actual, reference)
            for actual, reference in zip(actual_items, expected_items, strict=True)
        )
    return True
