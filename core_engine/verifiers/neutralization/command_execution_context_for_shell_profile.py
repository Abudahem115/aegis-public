"""Construct canonical command-execution contexts."""

from .command_execution_context import CommandExecutionContext
from .constants import COMMAND_EXECUTION_CONTEXT_SCHEMA_VERSION
from .shell_profile import ShellProfile


def command_execution_context_for_shell_profile(
    shell_profile: ShellProfile,
) -> CommandExecutionContext:
    """Return the canonical versioned context for a reviewed shell profile."""

    if not isinstance(shell_profile, ShellProfile):
        raise TypeError("shell_profile must be a ShellProfile")
    if shell_profile is ShellProfile.POSIX_SH:
        context_id = "aegis.command-shell.posix-sh"
    else:
        context_id = "aegis.command-shell.windows-cmd"
    return CommandExecutionContext(
        context_schema_version=COMMAND_EXECUTION_CONTEXT_SCHEMA_VERSION,
        context_id=context_id,
        context_version="1.0.0",
        shell_profile=shell_profile,
    )
