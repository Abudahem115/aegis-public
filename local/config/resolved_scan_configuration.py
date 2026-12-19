"""Effective scan settings after command-line precedence is applied."""

from dataclasses import dataclass

from core_engine.parsers import LanguageId

from .project_configuration import ProjectConfiguration


@dataclass(frozen=True, slots=True)
class ResolvedScanConfiguration:
    """Bind effective language choice to immutable project configuration."""

    project_configuration: ProjectConfiguration
    language_id: LanguageId
    language_source: str
