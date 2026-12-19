"""Reject rewritten/omitted prefix evidence even after honestly recomputing IDs."""

from ....exceptions import VerifierContractError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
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
from ...taint import TaintPolicy
from .build_python_project_code_paths import build_python_project_code_paths


def validate_python_project_code_paths(
    constraints: tuple[ProjectCodePathConstraint, ...],
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    evidence: ProjectCodeExecutionEvidence,
    requested_policies: tuple[TaintPolicy, ...],
) -> None:
    if not isinstance(constraints, tuple) or any(
        not isinstance(item, ProjectCodePathConstraint) for item in constraints
    ):
        raise VerifierContractError("Expected immutable project code path constraints.")
    expected = build_python_project_code_paths(
        modules, tracking, evidence, requested_policies
    )
    if constraints != expected or any(
        item.constraint_id != project_code_path_constraint_id(item)
        for item in constraints
    ):
        raise VerifierContractError(
            "Project code paths disagree with source-bound prefix replay."
        )
