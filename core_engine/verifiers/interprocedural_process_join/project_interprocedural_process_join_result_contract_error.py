"""Entry point for checking ProjectInterproceduralProcessJoinResult."""

from ...parsers import CallGraph
from ..interprocedural_taint import ProjectInterproceduralTaint
from ..process_execution import ModuleProcessExecution, ProcessExecutionContext
from ..taint import TaintPolicy
from .project_interprocedural_process_join_result import (
    ProjectInterproceduralProcessJoinResult,
)
from .project_interprocedural_process_join_result_contract_checker import (
    ProjectInterproceduralProcessJoinResultContractChecker,
)


def project_interprocedural_process_join_result_contract_error(
    result: object,
    interprocedural_taint: ProjectInterproceduralTaint,
    process_executions: tuple[ModuleProcessExecution, ...],
    graph: CallGraph,
    policy: TaintPolicy,
    context: ProcessExecutionContext,
) -> str | None:
    """Return the first contract error for result, or None."""

    if not isinstance(result, ProjectInterproceduralProcessJoinResult):
        return (
            "Expected ProjectInterproceduralProcessJoinResult, "
            f"got {type(result).__name__}."
        )
    return ProjectInterproceduralProcessJoinResultContractChecker(
        result,
        interprocedural_taint,
        process_executions,
        graph,
        policy,
        context,
    ).check()
