"""Backward-compatible entry point for descriptor-backed file validation."""

from .constants import MAX_FILE_SIZE_BYTES
from .file_snapshot import FileSnapshot
from .path_types import PathInput
from .read_file_snapshot import read_file_snapshot


def check_file_existence(
    real_path: PathInput,
    root_dir: PathInput,
    max_size_bytes: int = MAX_FILE_SIZE_BYTES,
) -> FileSnapshot:
    """Return the same safe snapshot as ``read_file_snapshot``."""
    return read_file_snapshot(real_path, root_dir, max_size_bytes)
