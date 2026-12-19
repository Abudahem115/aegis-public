"""Evaluate the exhaustive owned prefix set after one source-backed preflight."""

from ....exceptions import VerifierContractError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...contracts import SolverLimits
from ...contracts.solver_limits_contract_error import solver_limits_contract_error
from ...project_code_execution.project_code_execution_evidence import (
    ProjectCodeExecutionEvidence,
)
from ...project_code_execution.project_code_path_evaluation import (
    ProjectCodePathEvaluation,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...solver.solve_validated_project_code_path import (
    _solve_validated_project_code_path,
)
from ...taint import TaintPolicy
from .build_python_project_code_paths import build_python_project_code_paths


def evaluate_python_project_code_paths(
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    evidence: ProjectCodeExecutionEvidence,
    requested_policies: tuple[TaintPolicy, ...],
    limits: SolverLimits,
) -> tuple[ProjectCodePathEvaluation, ...]:
    """No caller-supplied formula can bypass reconstruction through this API.

    Retain SAT, UNSAT and UNKNOWN in canonical constraint order. A native failure
    raises rather than returning a deceptively complete shortened collection.
    An empty tuple is absence of assessed paths, never SAFE or whole coverage.
    """

    error = solver_limits_contract_error(limits)
    if error is not None:
        raise VerifierContractError(error)
    constraints = build_python_project_code_paths(
        modules, tracking, evidence, requested_policies
    )
    return tuple(
        ProjectCodePathEvaluation(
            constraint, _solve_validated_project_code_path(constraint, limits)
        )
        for constraint in constraints
    )
