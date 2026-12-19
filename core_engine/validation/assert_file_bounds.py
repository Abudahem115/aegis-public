"""Apply path-containment, file-type, and size preflight checks."""

import os
import stat

from ..exceptions import (
    FileAccessDeniedError,
    FileSizeBoundaryError,
    InvalidFileTypeError,
    PathTraversalError,
)
from ._coerce_path import _coerce_path
from ._validate_limits import _validate_limits
from .constants import DEFAULT_MAX_LINE_COUNT, MAX_FILE_SIZE_BYTES
from .is_path_within_root import is_path_within_root
from .path_types import PathInput


def assert_file_bounds(
    file_path: PathInput,
    root_dir: PathInput,
    max_size_bytes: int = MAX_FILE_SIZE_BYTES,
    max_line_count: int = DEFAULT_MAX_LINE_COUNT,
) -> str:
    """Resolve an in-root regular file and apply cheap metadata gates.

    This preflight does not replace the authoritative descriptor-backed read
    performed by ``read_file_snapshot``.
    """
    _validate_limits(max_size_bytes, max_line_count)
    root_path = _coerce_path(root_dir, "root_dir")
    input_path = _coerce_path(file_path, "file_path")

    if not os.path.isdir(root_path):
        raise ValueError(
            "root_dir must be a non-empty path to an existing directory. "
            f"Got: {root_path!r}"
        )

    real_root = os.path.realpath(root_path)
    candidate = (
        input_path if os.path.isabs(input_path) else os.path.join(real_root, input_path)
    )
    real_file = os.path.realpath(candidate)

    if not is_path_within_root(real_file, real_root):
        raise PathTraversalError(
            message="Path Traversal or Symlink violation detected.",
            details=f"'{input_path}' resolves outside the configured root boundary.",
        )

    try:
        file_stat = os.stat(real_file, follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError):
        return real_file
    except PermissionError as err:
        raise FileAccessDeniedError(
            message="Permission denied while inspecting target file metadata.",
            details=f"Resolved path: {real_file}",
        ) from err
    except OSError as err:
        raise FileAccessDeniedError(
            message="OS error while inspecting target file metadata.",
            details=f"Resolved path: {real_file} | {err}",
        ) from err

    if not stat.S_ISREG(file_stat.st_mode):
        raise InvalidFileTypeError(
            message="Target path is not a regular file.",
            details=f"'{file_path}' resolved to a non-regular file (mode={oct(file_stat.st_mode)}).",
        )

    if file_stat.st_size > max_size_bytes:
        raise FileSizeBoundaryError(
            message="File size boundary limit exceeded.",
            details=(
                f"{file_stat.st_size / 1024 / 1024:.2f}MB exceeds "
                f"{max_size_bytes / 1024 / 1024:.2f}MB threshold."
            ),
        )

    return real_file
