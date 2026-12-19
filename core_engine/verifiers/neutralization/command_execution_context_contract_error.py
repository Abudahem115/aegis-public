"""Fail-closed validation for explicit command contexts."""

from .command_execution_context import CommandExecutionContext
from .command_execution_context_for_shell_profile import (
    command_execution_context_for_shell_profile,
)
from .shell_profile import ShellProfile


def command_execution_context_contract_error(context: object) -> str | None:
    """Return the first command-context contract violation."""

    if not isinstance(context, CommandExecutionContext):
        return f"Expected CommandExecutionContext, got {type(context).__name__}."
    if not isinstance(context.shell_profile, ShellProfile):
        return "Command context shell profile is malformed."
    expected = command_execution_context_for_shell_profile(context.shell_profile)
    if context != expected:
        return "Command context identity, schema, or version is not canonical."
    return None
