"""Canonical Python DB-API cursor-execution context constructor."""

from ...parsers import LanguageId
from .constants import SQL_EXECUTION_CONTEXT_SCHEMA_VERSION
from .sql_execution_context import SqlExecutionContext


def python_sql_execution_context() -> SqlExecutionContext:
    """Return the pinned Python DB-API parameter-binding context."""

    return SqlExecutionContext(
        context_schema_version=SQL_EXECUTION_CONTEXT_SCHEMA_VERSION,
        context_id="aegis.python.sql.cursor-execute",
        context_version="1.0.0",
        language_id=LanguageId.PYTHON,
        binding_profile="python-dbapi-2.0-parameter-binding",
    )
