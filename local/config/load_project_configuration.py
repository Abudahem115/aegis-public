"""Load one root-local project configuration or closed defaults."""

import os
from pathlib import Path

from .constants import PROJECT_CONFIGURATION_FILE_NAME
from .default_project_configuration import default_project_configuration
from .parse_project_configuration import parse_project_configuration
from .project_configuration import ProjectConfiguration
from .project_configuration_source import ProjectConfigurationSource
from .read_project_configuration_snapshot import read_project_configuration_snapshot


def load_project_configuration(
    project_path: str,
    *,
    enabled: bool = True,
) -> ProjectConfiguration:
    """Read only PROJECT/aegis.toml; never search parents or environment state."""

    if not enabled:
        return default_project_configuration(ProjectConfigurationSource.DISABLED)
    root = Path(os.path.realpath(os.fspath(project_path)))
    if not root.is_dir():
        return default_project_configuration()
    configuration_path = root / PROJECT_CONFIGURATION_FILE_NAME
    if not os.path.lexists(configuration_path):
        return default_project_configuration()
    snapshot = read_project_configuration_snapshot(root, configuration_path)
    return parse_project_configuration(snapshot)
