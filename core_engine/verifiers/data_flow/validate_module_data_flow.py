"""Typed public trust boundary for module data flow."""

from ...exceptions import VerifierContractError
from ..cfg import ModuleCFG
from .module_data_flow import ModuleDataFlow
from .module_data_flow_contract_error import module_data_flow_contract_error


def validate_module_data_flow(
    result: ModuleDataFlow,
    graph: ModuleCFG,
) -> None:
    """Raise a typed error when module data flow violates its contract."""

    error = module_data_flow_contract_error(result, graph)
    if error is not None:
        raise VerifierContractError(
            "Module data-flow contract validation failed.",
            error,
        )
