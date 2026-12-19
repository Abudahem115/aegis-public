"""Immutable explicit target context for process execution."""

from dataclasses import dataclass

from .process_platform_profile import ProcessPlatformProfile


@dataclass(frozen=True, slots=True)
class ProcessExecutionContext:
    """Bind process claims to one versioned target-platform profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    platform_profile: ProcessPlatformProfile
