"""Capture a bounded, descriptor-backed source-file snapshot."""

from __future__ import annotations

import errno
import hashlib
import os
import stat

from ..exceptions import (
    FileAccessDeniedError,
    FileChangedDuringValidationError,
    FileSizeBoundaryError,
    InvalidFileTypeError,
    PathTraversalError,
    TargetFileMissingError,
)
from ._coerce_path import _coerce_path
from ._open_flags import _open_flags
from ._raise_if_path_changed import _raise_if_path_changed
from ._read_bounded import _read_bounded
from ._same_file_identity import _same_file_identity
from ._same_file_metadata import _same_file_metadata
from ._verify_stable_reread import _verify_stable_reread
from .constants import MAX_FILE_SIZE_BYTES
from .file_snapshot import FileSnapshot
from .is_path_within_root import is_path_within_root
from .path_types import PathInput


def read_file_snapshot(
    real_path: PathInput,
    root_dir: PathInput,
    max_size_bytes: int = MAX_FILE_SIZE_BYTES,
) -> FileSnapshot:
    """Return an immutable snapshot captured through one validated descriptor."""
    root_input = _coerce_path(root_dir, "root_dir")
    if not os.path.isdir(root_input):
        raise ValueError("root_dir must be a non-empty path to an existing directory.")
    root = os.path.realpath(root_input)
    path_input = _coerce_path(real_path, "real_path")
    candidate = (
        path_input if os.path.isabs(path_input) else os.path.join(root, path_input)
    )
    path = os.path.realpath(candidate)
    if isinstance(max_size_bytes, bool) or not isinstance(max_size_bytes, int):
        raise TypeError("max_size_bytes must be an integer.")
    if max_size_bytes <= 0:
        raise ValueError("max_size_bytes must be greater than zero.")
    if not is_path_within_root(path, root):
        raise PathTraversalError(
            message="Target path is outside the configured root boundary.",
            details=f"Resolved path: {path}",
        )

    descriptor = -1
    try:
        descriptor = os.open(path, _open_flags())
    except FileNotFoundError as err:
        raise TargetFileMissingError(
            message="Target file does not exist.",
            details=f"Resolved path: {path}",
        ) from err
    except PermissionError as err:
        raise FileAccessDeniedError(
            message="Read permission denied for target file.",
            details=f"Resolved path: {path}",
        ) from err
    except OSError as err:
        if err.errno in {errno.ELOOP, errno.ENXIO, errno.ENODEV}:
            raise InvalidFileTypeError(
                message="Target path became a symlink or special file before it was opened.",
                details=f"Resolved path: {path}",
            ) from err
        raise FileAccessDeniedError(
            message="Unexpected OS-level error while opening target file.",
            details=f"Resolved path: {path} | {err}",
        ) from err

    try:
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            descriptor = -1
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise InvalidFileTypeError(
                    message="Target path is not a regular file.",
                    details=f"Resolved path: {path} | mode={oct(before.st_mode)}",
                )
            if before.st_size > max_size_bytes:
                raise FileSizeBoundaryError(
                    message="File size boundary limit exceeded.",
                    details=(
                        f"Resolved path: {path} | {before.st_size / 1024 / 1024:.2f}MB "
                        f"exceeds {max_size_bytes / 1024 / 1024:.2f}MB."
                    ),
                )

            _raise_if_path_changed(path, root, before)
            content = _read_bounded(handle, max_size_bytes, path)
            after = os.fstat(handle.fileno())

            if not _same_file_identity(before, after) or not _same_file_metadata(
                before,
                after,
            ):
                raise FileChangedDuringValidationError(
                    message="Target file changed while its snapshot was being read.",
                    details=f"Resolved path: {path}",
                )
            if len(content) != after.st_size:
                raise FileChangedDuringValidationError(
                    message="Target file size did not match the captured snapshot.",
                    details=(
                        f"Resolved path: {path} | expected={after.st_size}, "
                        f"captured={len(content)}"
                    ),
                )
            _verify_stable_reread(handle, content, max_size_bytes, path)
            verified_after = os.fstat(handle.fileno())
            if not _same_file_identity(
                before, verified_after
            ) or not _same_file_metadata(
                before,
                verified_after,
            ):
                raise FileChangedDuringValidationError(
                    message="Target file changed during verification reread.",
                    details=f"Resolved path: {path}",
                )
            _raise_if_path_changed(path, root, verified_after)
    finally:
        if descriptor >= 0:
            os.close(descriptor)

    text = content.decode("utf-8", errors="replace")
    line_count = sum(1 for line in text.splitlines() if line.strip())
    return FileSnapshot(
        path=path,
        content=content,
        size_bytes=len(content),
        non_empty_line_count=line_count,
        sha256=hashlib.sha256(content).hexdigest(),
    )
