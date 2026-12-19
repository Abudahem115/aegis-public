"""Fail-closed validation for Python SQL-execution contexts."""

from .python_sql_execution_context import python_sql_execution_context
from .sql_execution_context import SqlExecutionContext


def sql_execution_context_contract_error(context: object) -> str | None:
    """Return the first malformed or noncanonical SQL context field."""

    if not isinstance(context, SqlExecutionContext):
        return f"Expected SqlExecutionContext, got {type(context).__name__}."
    if context != python_sql_execution_context():
        return "SqlExecutionContext must equal the canonical Python profile."
    return None
