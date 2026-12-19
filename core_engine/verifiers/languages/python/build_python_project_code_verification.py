"""Build exhaustive conditional policy results from source-replayed evidence."""

from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...contracts import SolverLimits
from ...project_code_execution import ProjectCodeExecutionEvidence
from ...project_code_violation.assemble_code_verification_result import (
    assemble_code_verification_result,
)
from ...project_code_violation.build_code_violation_constraint import (
    build_code_violation_constraint,
)
from ...project_code_violation.project_code_verification_result import (
    ProjectCodeVerificationResult,
)
from ...project_code_violation.project_code_violation_record import (
    ProjectCodeViolationRecord,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...solver.solve_validated_project_code_violation import (
    _solve_validated_project_code_violation,
)
from ...taint import TaintPolicy
from .build_python_project_code_control_evidence import (
    build_python_project_code_control_evidence,
)


def build_python_project_code_verification(
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    code_evidence: ProjectCodeExecutionEvidence,
    requested_policies: tuple[TaintPolicy, ...],
    limits: SolverLimits,
) -> ProjectCodeVerificationResult:
    control = build_python_project_code_control_evidence(
        modules, tracking, code_evidence, requested_policies, limits
    )
    records: list[ProjectCodeViolationRecord] = []
    for assessment in control.assessments:
        constraint = build_code_violation_constraint(assessment, control.evidence_id)
        records.append(
            ProjectCodeViolationRecord(
                assessment,
                constraint,
                _solve_validated_project_code_violation(constraint, limits),
            )
        )
    return assemble_code_verification_result(control, tuple(records))
