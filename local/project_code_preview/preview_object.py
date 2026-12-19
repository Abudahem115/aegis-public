"""Exact JSON-object boundary for the opt-in response validator."""

from typing import Any, cast

from local.sandbox.sandbox_execution_error import SandboxExecutionError


def preview_object(value: object, keys: set[str]) -> dict[str, Any]:
    if type(value) is not dict:
        raise SandboxExecutionError("Project-code preview object fields are invalid.")
    mapping = cast(dict[str, Any], value)
    if set(mapping) != keys:
        raise SandboxExecutionError("Project-code preview object fields are invalid.")
    return mapping
