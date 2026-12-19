"""Create the default root-local configuration without overwriting bytes."""

import os
from contextlib import suppress
from pathlib import Path

from .constants import (
    DEFAULT_PROJECT_CONFIGURATION_CONTENT,
    PROJECT_CONFIGURATION_FILE_NAME,
)
from .load_project_configuration import load_project_configuration
from .project_configuration import ProjectConfiguration
from .project_configuration_error import ProjectConfigurationError


def create_project_configuration(project_path: str) -> ProjectConfiguration:
    """Exclusively create PROJECT/aegis.toml and return its validated snapshot."""

    try:
        root = Path(project_path).resolve(strict=True)
    except OSError as error:
        raise ProjectConfigurationError(
            "Project root could not be resolved for initialization.",
            f"{type(error).__name__}: {error}",
        ) from error
    if not root.is_dir():
        raise ProjectConfigurationError(
            "Project initialization requires an existing directory.",
            str(root),
        )
    target = root / PROJECT_CONFIGURATION_FILE_NAME
    descriptor = -1
    created = False
    try:
        descriptor = os.open(
            target,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_BINARY", 0),
            0o644,
        )
        created = True
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            descriptor = -1
            handle.write(DEFAULT_PROJECT_CONFIGURATION_CONTENT)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError as error:
        raise ProjectConfigurationError(
            "Project configuration already exists; AEGis will not overwrite it.",
            str(target),
        ) from error
    except OSError as error:
        if created:
            with suppress(OSError):
                target.unlink(missing_ok=True)
        raise ProjectConfigurationError(
            "Project configuration could not be created safely.",
            f"{type(error).__name__}: {error}",
        ) from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    return load_project_configuration(str(root))
