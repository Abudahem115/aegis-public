"""Reject non-JSON runtime types and excessive nesting before semantic checks."""

from typing import Any, cast

from core_engine.parsers.limits import MAX_PROJECT_SOURCES
from local.sandbox.sandbox_execution_error import SandboxExecutionError


def preview_json_value(value: object, depth: int = 0) -> None:
    if depth > 16:
        raise SandboxExecutionError(
            "Project-code preview nesting exceeds its wire budget."
        )
    if type(value) is dict:
        mapping = cast(dict[Any, Any], value)
        if len(mapping) > 32 or any(type(key) is not str for key in mapping):
            raise SandboxExecutionError(
                "Project-code preview object types are invalid."
            )
        for item in mapping.values():
            preview_json_value(item, depth + 1)
    elif type(value) is list:
        items = cast(list[Any], value)
        if len(items) > MAX_PROJECT_SOURCES:
            raise SandboxExecutionError(
                "Project-code preview list exceeds its wire budget."
            )
        for item in items:
            preview_json_value(item, depth + 1)
    elif value is not None and type(value) not in (str, int, bool):
        raise SandboxExecutionError(
            "Project-code preview contains a non-JSON contract value."
        )
