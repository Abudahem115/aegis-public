"""Typed public trust boundary for function data flow."""

from ...exceptions import VerifierContractError
from ..cfg import FunctionCFG
from .function_data_flow import FunctionDataFlow
from .function_data_flow_contract_error import function_data_flow_contract_error


def validate_function_data_flow(
    result: FunctionDataFlow,
    graph: FunctionCFG,
) -> None:
    """Raise a typed error when function data flow violates its contract."""

    error = function_data_flow_contract_error(result, graph)
    if error is not None:
        raise VerifierContractError(
            "Function data-flow contract validation failed.",
            error,
        )
