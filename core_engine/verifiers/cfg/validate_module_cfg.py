"""Typed public trust boundary for one module CFG."""

from ...exceptions import VerifierContractError
from .module_cfg import ModuleCFG
from .module_cfg_contract_error import module_cfg_contract_error


def validate_module_cfg(graph: ModuleCFG) -> None:
    """Raise a typed error when a module CFG violates its contract."""

    error = module_cfg_contract_error(graph)
    if error is not None:
        raise VerifierContractError("Module CFG contract validation failed.", error)
