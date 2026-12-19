"""Capture one bounded stable project-configuration snapshot."""

from pathlib import Path

from core_engine.exceptions import ValidationError
from core_engine.validation import FileSnapshot, read_file_snapshot

from .constants import MAX_PROJECT_CONFIGURATION_BYTES
from .project_configuration_error import ProjectConfigurationError


def read_project_configuration_snapshot(
    project_root: Path,
    configuration_path: Path,
) -> FileSnapshot:
    """Reuse the validation layer and reject configuration symlinks."""

    if configuration_path.is_symlink():
        raise ProjectConfigurationError(
            "Project configuration must not be a symbolic link.",
            str(configuration_path),
        )
    try:
        snapshot = read_file_snapshot(
            configuration_path,
            project_root,
            max_size_bytes=MAX_PROJECT_CONFIGURATION_BYTES,
        )
    except ValidationError as error:
        raise ProjectConfigurationError(
            "Project configuration could not be captured safely.",
            str(error),
        ) from error
    if configuration_path.is_symlink():
        raise ProjectConfigurationError(
            "Project configuration changed into a symbolic link during capture.",
            str(configuration_path),
        )
    return snapshot
