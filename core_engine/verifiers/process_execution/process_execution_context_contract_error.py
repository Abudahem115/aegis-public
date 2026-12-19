"""Fail-closed structural checks for process-execution contexts."""

from .process_execution_context import ProcessExecutionContext
from .process_execution_context_for_platform_profile import (
    process_execution_context_for_platform_profile,
)
from .process_platform_profile import ProcessPlatformProfile


def process_execution_context_contract_error(context: object) -> str | None:
    """Return the first context violation, or None when canonical."""

    if not isinstance(context, ProcessExecutionContext):
        return f"Expected ProcessExecutionContext, got {type(context).__name__}."
    if not isinstance(context.platform_profile, ProcessPlatformProfile):
        return "Process execution platform profile is malformed."
    expected = process_execution_context_for_platform_profile(context.platform_profile)
    if context != expected:
        return "Process execution context is not the canonical reviewed value."
    return None
