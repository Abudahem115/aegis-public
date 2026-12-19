"""Read a file handle without crossing the configured size limit."""

from typing import BinaryIO

from ..exceptions import FileAccessDeniedError, FileSizeBoundaryError
from .constants import READ_CHUNK_BYTES


def _read_bounded(handle: BinaryIO, max_size_bytes: int, real_path: str) -> bytes:
    """Read no more than the configured limit plus one sentinel byte."""
    chunks: list[bytes] = []
    remaining = max_size_bytes + 1
    try:
        while remaining > 0:
            chunk = handle.read(min(READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as error:
        raise FileAccessDeniedError(
            message="OS error while reading the validated file descriptor.",
            details=f"Resolved path: {real_path} | {error}",
        ) from error

    content = b"".join(chunks)
    if len(content) > max_size_bytes:
        raise FileSizeBoundaryError(
            message="File size boundary limit exceeded while reading.",
            details=(
                f"Resolved path: {real_path} | Read more than "
                f"{max_size_bytes / 1024 / 1024:.2f}MB."
            ),
        )
    return content
