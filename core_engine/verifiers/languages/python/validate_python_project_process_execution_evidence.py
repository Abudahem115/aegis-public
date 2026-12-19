"""Accept neutral process evidence only after complete independent source replay."""

from ....exceptions import VerifierContractError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...process_execution import ProcessExecutionContext
from ...project_process_execution import ProjectProcessExecutionEvidence
from ...project_process_execution.project_process_contract_shape_matches import (
    project_process_contract_shape_matches,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...taint import TaintPolicy
from .build_python_project_process_execution_evidence import (
    build_python_project_process_execution_evidence,
)


def validate_python_project_process_execution_evidence(
    value: ProjectProcessExecutionEvidence,
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    requested_policies: tuple[TaintPolicy, ...],
    context: ProcessExecutionContext,
) -> None:
    """Recomputed IDs cannot authorize changed roles or dropped terminal flows."""

    expected = build_python_project_process_execution_evidence(
        modules, tracking, requested_policies, context
    )
    if not project_process_contract_shape_matches(value, expected) or value != expected:
        raise VerifierContractError(
            "Project process evidence differs from full source replay."
        )
