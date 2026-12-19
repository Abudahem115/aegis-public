"""Immutable validated AEGis project configuration."""

from dataclasses import dataclass

from core_engine.parsers import LanguageId

from .project_configuration_source import ProjectConfigurationSource


@dataclass(frozen=True, slots=True)
class ProjectConfiguration:
    """Carry only repository-controlled settings that cannot weaken policy."""

    schema_version: str
    language_id: LanguageId
    wall_timeout_seconds: float
    memory_limit_bytes: int
    cpu_limit_seconds: int
    source: ProjectConfigurationSource
    path: str | None
    sha256: str | None
