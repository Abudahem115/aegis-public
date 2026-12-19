"""Canonical Python import search-path context constructor."""

from ...parsers import LanguageId
from .constants import IMPORT_SEARCH_PATH_CONTEXT_SCHEMA_VERSION
from .import_search_path_context import ImportSearchPathContext


def python_import_search_path_context() -> ImportSearchPathContext:
    """Return the pinned Python import search-path context."""

    return ImportSearchPathContext(
        context_schema_version=IMPORT_SEARCH_PATH_CONTEXT_SCHEMA_VERSION,
        context_id="aegis.python.import.search-path",
        context_version="1.0.0",
        language_id=LanguageId.PYTHON,
        resolution_profile="cpython-3.12-sys-path-first-match",
    )
