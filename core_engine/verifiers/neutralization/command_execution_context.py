"""Immutable explicit command-execution context."""

from dataclasses import dataclass

from .shell_profile import ShellProfile


@dataclass(frozen=True, slots=True)
class CommandExecutionContext:
    """Bind neutralization claims to one versioned target shell profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    shell_profile: ShellProfile
