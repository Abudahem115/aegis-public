"""Detect pathname replacement during snapshot capture."""

import os

from ..exceptions import (
    FileAccessDeniedError,
    FileChangedDuringValidationError,
    PathTraversalError,
)
from ._same_file_identity import _same_file_identity
from .is_path_within_root import is_path_within_root
from .path_types import PathInput


def _raise_if_path_changed(
    real_path: str,
    root_dir: PathInput,
    opened_stat: os.stat_result,
) -> None:
    """Ensure the pathname still resolves in-root and identifies the open file."""
    if not is_path_within_root(real_path, root_dir):
        raise PathTraversalError(
            message="Target path escaped the configured root during validation.",
            details=f"Resolved path: {real_path}",
        )

    try:
        path_stat = os.stat(real_path, follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError) as err:
        raise FileChangedDuringValidationError(
            message="Target file disappeared during validation.",
            details=f"Resolved path: {real_path}",
        ) from err
    except PermissionError as err:
        raise FileAccessDeniedError(
            message="Permission denied while rechecking target file identity.",
            details=f"Resolved path: {real_path}",
        ) from err
    except OSError as err:
        raise FileChangedDuringValidationError(
            message="Unable to recheck target file identity.",
            details=f"Resolved path: {real_path} | {err}",
        ) from err

    if not _same_file_identity(opened_stat, path_stat):
        raise FileChangedDuringValidationError(
            message="Target file identity changed during validation.",
            details=f"Resolved path: {real_path}",
        )
