"""Fail-closed validation for Python import search-path contexts."""

from .import_search_path_context import ImportSearchPathContext
from .python_import_search_path_context import python_import_search_path_context


def import_search_path_context_contract_error(context: object) -> str | None:
    """Reject anything that is not the canonical Python search-path context."""

    if not isinstance(context, ImportSearchPathContext):
        return f"Expected ImportSearchPathContext, got {type(context).__name__}."
    if context != python_import_search_path_context():
        return "ImportSearchPathContext must equal the canonical Python profile."
    return None
