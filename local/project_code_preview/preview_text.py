"""Reject control-bearing and oversized diagnostic text before presentation."""

from local.sandbox.sandbox_execution_error import SandboxExecutionError


def preview_text(value: object, maximum: int = 4096) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= maximum
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise SandboxExecutionError("Project-code preview text is invalid.")
    return value
