"""Verify that descriptor content remains stable across the bounded read."""

from typing import BinaryIO

from ..exceptions import FileAccessDeniedError, FileChangedDuringValidationError
from ._read_bounded import _read_bounded


def _verify_stable_reread(
    handle: BinaryIO,
    content: bytes,
    max_size_bytes: int,
    real_path: str,
) -> None:
    """Re-read the same descriptor and reject same-metadata content changes."""

    try:
        handle.seek(0)
    except OSError as error:
        raise FileAccessDeniedError(
            message="Unable to seek the validated file descriptor for verification.",
            details=f"Resolved path: {real_path} | {error}",
        ) from error
    verification_content = _read_bounded(handle, max_size_bytes, real_path)
    if verification_content != content:
        raise FileChangedDuringValidationError(
            message="Target file content changed during validation.",
            details=f"Resolved path: {real_path}",
        )
