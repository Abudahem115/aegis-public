"""Origin of one effective project configuration."""

from enum import StrEnum


class ProjectConfigurationSource(StrEnum):
    """Distinguish repository bytes from defaults and an explicit bypass."""

    BUILT_IN_DEFAULTS = "built_in_defaults"
    PROJECT_FILE = "project_file"
    DISABLED = "disabled"
