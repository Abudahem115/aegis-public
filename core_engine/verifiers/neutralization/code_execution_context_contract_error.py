"""Fail-closed validation for Python code-execution contexts."""

from .code_execution_context import CodeExecutionContext
from .python_code_execution_context import python_code_execution_context


def code_execution_context_contract_error(context: object) -> str | None:
    """Return the first malformed or noncanonical code context field."""

    if not isinstance(context, CodeExecutionContext):
        return f"Expected CodeExecutionContext, got {type(context).__name__}."
    if context != python_code_execution_context():
        return "CodeExecutionContext must equal the canonical Python profile."
    return None
