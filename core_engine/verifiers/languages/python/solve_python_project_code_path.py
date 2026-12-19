"""Revalidate one source-bound string-prefix formula before bounded Z3 solving."""

from ....exceptions import VerifierContractError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...contracts import (
    ConstraintEvaluation,
    SolverLimits,
)
from ...contracts.solver_limits_contract_error import solver_limits_contract_error
from ...project_code_execution.project_code_execution_evidence import (
    ProjectCodeExecutionEvidence,
)
from ...project_code_execution.project_code_path_constraint import (
    ProjectCodePathConstraint,
)
from ...project_code_execution.project_code_path_constraint_id import (
    project_code_path_constraint_id,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...solver.solve_validated_project_code_path import (
    _solve_validated_project_code_path,
)
from ...taint import TaintPolicy
from .build_python_project_code_paths import build_python_project_code_paths


def solve_python_project_code_path(
    constraint: ProjectCodePathConstraint,
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    evidence: ProjectCodeExecutionEvidence,
    requested_policies: tuple[TaintPolicy, ...],
    limits: SolverLimits,
) -> ConstraintEvaluation:
    error = solver_limits_contract_error(limits)
    if error is not None:
        raise VerifierContractError(error)
    if not isinstance(constraint, ProjectCodePathConstraint):
        raise VerifierContractError("Expected a source-bound project code path.")
    expected = build_python_project_code_paths(
        modules, tracking, evidence, requested_policies
    )
    if (
        constraint not in expected
        or constraint.constraint_id != project_code_path_constraint_id(constraint)
    ):
        raise VerifierContractError(
            "Project code path disagrees with source-bound prefix replay."
        )
    return _solve_validated_project_code_path(constraint, limits)
