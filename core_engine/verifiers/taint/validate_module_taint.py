"""Typed public trust boundary for module taint."""

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..data_flow import ModuleDataFlow
from .module_taint import ModuleTaint
from .module_taint_contract_error import module_taint_contract_error
from .taint_policy import TaintPolicy


def validate_module_taint(
    result: ModuleTaint,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    policy: TaintPolicy,
) -> None:
    """Raise a typed error when module taint violates its contract."""

    error = module_taint_contract_error(
        result,
        module,
        graph,
        data_flow,
        policy,
    )
    if error is not None:
        raise VerifierContractError(
            "Module taint contract validation failed.",
            error,
        )
