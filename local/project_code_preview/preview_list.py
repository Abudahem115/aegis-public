"""Bound JSON lists before traversing records supplied by a worker."""

from typing import Any, cast

from local.sandbox.sandbox_execution_error import SandboxExecutionError


def preview_list(value: object, maximum: int) -> list[Any]:
    if type(value) is not list:
        raise SandboxExecutionError("Project-code preview collection is invalid.")
    items = cast(list[Any], value)
    if len(items) > maximum:
        raise SandboxExecutionError("Project-code preview collection is invalid.")
    return items
