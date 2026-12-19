"""Replay source, policy composition and every recorded conditional decision."""

from ....exceptions import VerifierContractError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...contracts import SolverLimits
from ...project_code_control import ProjectCodeControlEvidence
from ...project_code_control.code_control_contract_shape_matches import (
    code_control_contract_shape_matches,
)
from ...project_code_execution import ProjectCodeExecutionEvidence
from ...project_code_violation.assemble_code_verification_result import (
    assemble_code_verification_result,
)
from ...project_code_violation.build_code_violation_constraint import (
    build_code_violation_constraint,
)
from ...project_code_violation.code_violation_proof_basis import CodeViolationProofBasis
from ...project_code_violation.project_code_verification_result import (
    ProjectCodeVerificationResult,
)
from ...project_code_violation.project_code_violation_record import (
    ProjectCodeViolationRecord,
)
from ...project_code_violation.replayed_code_violation_evaluation import (
    replayed_code_violation_evaluation,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...solver.solve_validated_project_code_violation import (
    _solve_validated_project_code_violation,
)
from ...taint import TaintPolicy
from .validate_python_project_code_control_evidence import (
    validate_python_project_code_control_evidence,
)


def validate_python_project_code_verification(
    value: ProjectCodeVerificationResult,
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    code_evidence: ProjectCodeExecutionEvidence,
    requested_policies: tuple[TaintPolicy, ...],
    limits: SolverLimits,
) -> None:
    if (
        not isinstance(value, ProjectCodeVerificationResult)
        or not isinstance(value.source_control_evidence, ProjectCodeControlEvidence)
        or not isinstance(value.records, tuple)
    ):
        raise VerifierContractError("Expected immutable project code verification.")
    control = value.source_control_evidence
    validate_python_project_code_control_evidence(
        control, modules, tracking, code_evidence, requested_policies, limits
    )
    if len(value.records) != len(control.assessments):
        raise VerifierContractError("Code violation records are not exhaustive.")
    expected_records: list[ProjectCodeViolationRecord] = []
    for actual, source in zip(value.records, control.assessments, strict=True):
        if not isinstance(actual, ProjectCodeViolationRecord):
            raise VerifierContractError("Expected an owned code violation record.")
        constraint = build_code_violation_constraint(source, control.evidence_id)
        if (
            not code_control_contract_shape_matches(actual.constraint, constraint)
            or actual.constraint != constraint
        ):
            raise VerifierContractError(
                "Violation composition differs from source replay."
            )
        replayed = _solve_validated_project_code_violation(constraint, limits)
        evaluation = replayed_code_violation_evaluation(
            actual.evaluation,
            replayed,
            constraint.proof_basis is CodeViolationProofBasis.UNENCODED,
        )
        expected_records.append(
            ProjectCodeViolationRecord(source, constraint, evaluation)
        )
    expected = assemble_code_verification_result(control, tuple(expected_records))
    if not code_control_contract_shape_matches(value, expected) or value != expected:
        raise VerifierContractError(
            "Code verification disagrees with exhaustive source-bound policy replay."
        )
