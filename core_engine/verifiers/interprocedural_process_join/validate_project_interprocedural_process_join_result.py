"""Public validation for ProjectInterproceduralProcessJoinResult."""

from ...exceptions import VerifierContractError
from ...parsers import CallGraph
from ..interprocedural_taint import ProjectInterproceduralTaint
from ..process_execution import ModuleProcessExecution, ProcessExecutionContext
from ..taint import TaintPolicy
from .project_interprocedural_process_join_result import (
    ProjectInterproceduralProcessJoinResult,
)
from .project_interprocedural_process_join_result_contract_error import (
    project_interprocedural_process_join_result_contract_error,
)
from .validate_interprocedural_process_join_inputs import (
    validate_interprocedural_process_join_inputs,
)


def validate_project_interprocedural_process_join_result(
    result: ProjectInterproceduralProcessJoinResult,
    interprocedural_taint: ProjectInterproceduralTaint,
    process_executions: tuple[ModuleProcessExecution, ...],
    graph: CallGraph,
    policy: TaintPolicy,
    context: ProcessExecutionContext,
) -> None:
    """Raise VerifierContractError on invalid interprocedural process join result."""

    validate_interprocedural_process_join_inputs(
        interprocedural_taint,
        process_executions,
        graph,
        policy,
        context,
        graph.language_id,
    )
    error = project_interprocedural_process_join_result_contract_error(
        result,
        interprocedural_taint,
        process_executions,
        graph,
        policy,
        context,
    )
    if error is not None:
        raise VerifierContractError(
            "Interprocedural process join validation failed.",
            error,
        )
