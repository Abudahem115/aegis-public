"""Typed public boundary for module process-execution results."""

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..data_flow import ModuleDataFlow
from ..taint import ModuleTaint, TaintPolicy
from .module_process_execution import ModuleProcessExecution
from .module_process_execution_contract_error import (
    module_process_execution_contract_error,
)
from .process_execution_context import ProcessExecutionContext


def validate_module_process_execution(
    result: ModuleProcessExecution,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    policy: TaintPolicy,
    context: ProcessExecutionContext,
) -> None:
    """Raise a typed error when process-execution output is invalid."""

    error = module_process_execution_contract_error(
        result,
        module,
        graph,
        data_flow,
        module_taint,
        policy,
        context,
    )
    if error is not None:
        raise VerifierContractError(
            "Module process-execution validation failed.",
            error,
        )
