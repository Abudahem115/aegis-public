"""Orchestrate authoritative single-file validation."""

from ._warn_if_architecturally_large import _warn_if_architecturally_large
from .assert_file_bounds import assert_file_bounds
from .constants import DEFAULT_MAX_LINE_COUNT, MAX_FILE_SIZE_BYTES
from .file_snapshot import FileSnapshot
from .path_types import PathInput
from .read_file_snapshot import read_file_snapshot


def validate_file(
    file_path: PathInput,
    root_dir: PathInput,
    max_size_bytes: int = MAX_FILE_SIZE_BYTES,
    max_line_count: int = DEFAULT_MAX_LINE_COUNT,
) -> FileSnapshot:
    """Validate and capture a file exactly once for downstream parsing."""
    real_path = assert_file_bounds(
        file_path,
        root_dir,
        max_size_bytes=max_size_bytes,
        max_line_count=max_line_count,
    )
    snapshot = read_file_snapshot(
        real_path,
        root_dir,
        max_size_bytes=max_size_bytes,
    )
    _warn_if_architecturally_large(snapshot, max_line_count)
    return snapshot
