"""Typed public boundary for explicit command contexts."""

from ...exceptions import VerifierContractError
from .command_execution_context import CommandExecutionContext
from .command_execution_context_contract_error import (
    command_execution_context_contract_error,
)


def validate_command_execution_context(context: CommandExecutionContext) -> None:
    """Raise a typed error when a command context is malformed."""

    error = command_execution_context_contract_error(context)
    if error is not None:
        raise VerifierContractError(
            "Command execution context validation failed.",
            error,
        )
