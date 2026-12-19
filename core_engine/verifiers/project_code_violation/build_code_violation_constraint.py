"""Compose an owned control assessment with the declared development policy."""

from dataclasses import replace

from ..project_code_control import CodeControlStatus
from ..project_code_control.code_control_assessment import CodeControlAssessment
from .code_violation_proof_basis import CodeViolationProofBasis
from .constants import (
    PROJECT_CODE_VIOLATION_ASSUMPTIONS,
    PROJECT_CODE_VIOLATION_LIMITATIONS,
    PROJECT_CODE_VIOLATION_POLICY,
    PROJECT_CODE_VIOLATION_PROFILE,
    PROJECT_CODE_VIOLATION_SCHEMA,
)
from .project_code_violation_constraint import ProjectCodeViolationConstraint
from .project_code_violation_constraint_id import project_code_violation_constraint_id


def build_code_violation_constraint(
    assessment: CodeControlAssessment, control_evidence_id: str
) -> ProjectCodeViolationConstraint:
    basis = CodeViolationProofBasis.UNENCODED
    reasons = assessment.reason_codes
    witness = None
    if assessment.status is CodeControlStatus.SYNTAX_WITNESS:
        basis = CodeViolationProofBasis.WITNESS_CONJUNCTION
        reasons = ()
        witness = assessment.witness
    elif assessment.status is CodeControlStatus.TRACE_UNREACHABLE:
        basis = CodeViolationProofBasis.NECESSARY_PREFIX_REFUTATION
        reasons = ()
    value = ProjectCodeViolationConstraint(
        PROJECT_CODE_VIOLATION_SCHEMA,
        PROJECT_CODE_VIOLATION_PROFILE,
        "",
        control_evidence_id,
        assessment.source_assessment.flow.flow_id,
        PROJECT_CODE_VIOLATION_POLICY,
        basis,
        assessment.path.constraint,
        witness,
        reasons,
        PROJECT_CODE_VIOLATION_ASSUMPTIONS,
        PROJECT_CODE_VIOLATION_LIMITATIONS,
    )
    return replace(value, constraint_id=project_code_violation_constraint_id(value))
