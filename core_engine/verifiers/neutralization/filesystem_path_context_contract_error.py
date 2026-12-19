"""Fail-closed validation for Python filesystem path contexts."""

from .filesystem_path_context import FilesystemPathContext
from .python_filesystem_path_context import python_filesystem_path_context


def filesystem_path_context_contract_error(context: object) -> str | None:
    """Reject anything that is not the canonical Python path context."""

    if not isinstance(context, FilesystemPathContext):
        return f"Expected FilesystemPathContext, got {type(context).__name__}."
    if context != python_filesystem_path_context():
        return "FilesystemPathContext must equal the canonical Python profile."
    return None
