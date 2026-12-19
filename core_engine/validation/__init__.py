"""Public API for AEGis's file-validation boundary."""

from .assert_file_bounds import assert_file_bounds
from .constants import (
    DEFAULT_MAX_LINE_COUNT,
    MAX_DISCOVERED_BYTES,
    MAX_DISCOVERED_FILES,
    MAX_DISCOVERY_ENTRIES,
    MAX_FILE_SIZE_BYTES,
)
from .discover_project_files import discover_project_files
from .file_snapshot import FileSnapshot
from .read_file_snapshot import read_file_snapshot
from .validate_file import validate_file

__all__ = [
    "DEFAULT_MAX_LINE_COUNT",
    "MAX_DISCOVERED_BYTES",
    "MAX_DISCOVERED_FILES",
    "MAX_DISCOVERY_ENTRIES",
    "MAX_FILE_SIZE_BYTES",
    "FileSnapshot",
    "assert_file_bounds",
    "discover_project_files",
    "read_file_snapshot",
    "validate_file",
]
