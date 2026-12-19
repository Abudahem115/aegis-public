"""Apply explicit command-line precedence to project scan configuration."""

from core_engine.parsers import LanguageId

from .load_project_configuration import load_project_configuration
from .project_configuration_error import ProjectConfigurationError
from .resolved_scan_configuration import ResolvedScanConfiguration


def resolve_scan_configuration(
    project_path: str,
    command_line_language: str | None,
    *,
    project_configuration_enabled: bool = True,
) -> ResolvedScanConfiguration:
    """Resolve CLI > project file > built-in defaults without hidden sources."""

    configuration = load_project_configuration(
        project_path,
        enabled=project_configuration_enabled,
    )
    if command_line_language is None:
        return ResolvedScanConfiguration(
            configuration,
            configuration.language_id,
            configuration.source.value,
        )
    try:
        language_id = LanguageId(command_line_language)
    except ValueError as error:
        raise ProjectConfigurationError(
            "Command-line language is not registered.",
            repr(command_line_language),
        ) from error
    return ResolvedScanConfiguration(configuration, language_id, "command_line")
