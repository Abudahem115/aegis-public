"""Construct the deterministic built-in project configuration."""

from core_engine.parsers import LanguageId
from local.sandbox.constants import (
    DEFAULT_CPU_LIMIT_SECONDS,
    DEFAULT_MEMORY_LIMIT_BYTES,
    DEFAULT_WALL_TIMEOUT_SECONDS,
)

from .constants import PROJECT_CONFIGURATION_SCHEMA_VERSION
from .project_configuration import ProjectConfiguration
from .project_configuration_source import ProjectConfigurationSource


def default_project_configuration(
    source: ProjectConfigurationSource = ProjectConfigurationSource.BUILT_IN_DEFAULTS,
) -> ProjectConfiguration:
    """Return the closed defaults used when no project file is active."""

    return ProjectConfiguration(
        schema_version=PROJECT_CONFIGURATION_SCHEMA_VERSION,
        language_id=LanguageId.PYTHON,
        wall_timeout_seconds=DEFAULT_WALL_TIMEOUT_SECONDS,
        memory_limit_bytes=DEFAULT_MEMORY_LIMIT_BYTES,
        cpu_limit_seconds=DEFAULT_CPU_LIMIT_SECONDS,
        source=source,
        path=None,
        sha256=None,
    )
