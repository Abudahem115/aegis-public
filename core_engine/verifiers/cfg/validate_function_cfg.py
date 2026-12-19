"""Typed public trust boundary for one function CFG."""

from ...exceptions import VerifierContractError
from .function_cfg import FunctionCFG
from .function_cfg_contract_error import function_cfg_contract_error


def validate_function_cfg(graph: FunctionCFG) -> None:
    """Raise a typed error when a function CFG violates its contract."""

    error = function_cfg_contract_error(graph)
    if error is not None:
        raise VerifierContractError("Function CFG contract validation failed.", error)
