"""Canonical Python filesystem path-resolution context constructor."""

from ...parsers import LanguageId
from .constants import FILESYSTEM_PATH_CONTEXT_SCHEMA_VERSION
from .filesystem_path_context import FilesystemPathContext


def python_filesystem_path_context() -> FilesystemPathContext:
    """Return the pinned Python path-containment context."""

    return FilesystemPathContext(
        context_schema_version=FILESYSTEM_PATH_CONTEXT_SCHEMA_VERSION,
        context_id="aegis.python.filesystem.path-open",
        context_version="1.0.0",
        language_id=LanguageId.PYTHON,
        resolution_profile="posix-path-resolution-with-parent-references",
    )
