"""Typed public boundary for process-execution contexts."""

from ...exceptions import VerifierContractError
from .process_execution_context import ProcessExecutionContext
from .process_execution_context_contract_error import (
    process_execution_context_contract_error,
)


def validate_process_execution_context(context: ProcessExecutionContext) -> None:
    """Raise a typed error when a process context is not canonical."""

    error = process_execution_context_contract_error(context)
    if error is not None:
        raise VerifierContractError(
            "Process execution context validation failed.",
            error,
        )
