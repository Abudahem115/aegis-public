"""Construct canonical process-execution contexts."""

from .constants import PROCESS_EXECUTION_CONTEXT_SCHEMA_VERSION
from .process_execution_context import ProcessExecutionContext
from .process_platform_profile import ProcessPlatformProfile


def process_execution_context_for_platform_profile(
    platform_profile: ProcessPlatformProfile,
) -> ProcessExecutionContext:
    """Return the canonical context for one reviewed target platform."""

    if not isinstance(platform_profile, ProcessPlatformProfile):
        raise TypeError("platform_profile must be a ProcessPlatformProfile")
    return ProcessExecutionContext(
        context_schema_version=PROCESS_EXECUTION_CONTEXT_SCHEMA_VERSION,
        context_id=f"aegis.process-execution.{platform_profile.value}",
        context_version="1.0.0",
        platform_profile=platform_profile,
    )
