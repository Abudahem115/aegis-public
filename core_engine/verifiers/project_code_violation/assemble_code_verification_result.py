"""Keep all decisions and construct findings only from owned violation SAT."""

from dataclasses import replace

from ...exceptions import VerifierContractError
from ..contracts import SolverResult
from ..interprocedural_multihop import MultiHopCompleteness
from ..project_code_control import CodeControlStatus, ProjectCodeControlEvidence
from .code_violation_proof_basis import CodeViolationProofBasis
from .constants import (
    PROJECT_CODE_VERIFICATION_SCHEMA,
    PROJECT_CODE_VIOLATION_ASSUMPTIONS,
    PROJECT_CODE_VIOLATION_LIMITATIONS,
    PROJECT_CODE_VIOLATION_POLICY,
)
from .project_code_finding import ProjectCodeFinding
from .project_code_finding_id import project_code_finding_id
from .project_code_verification_result import ProjectCodeVerificationResult
from .project_code_verification_result_id import project_code_verification_result_id
from .project_code_violation_record import ProjectCodeViolationRecord


def assemble_code_verification_result(
    control: ProjectCodeControlEvidence, records: tuple[ProjectCodeViolationRecord, ...]
) -> ProjectCodeVerificationResult:
    if len(records) != len(control.assessments):
        raise VerifierContractError("Code violation records are not exhaustive.")
    findings: list[ProjectCodeFinding] = []
    for record in records:
        if record.evaluation.solver_result is not SolverResult.SAT:
            continue
        if (
            record.constraint.proof_basis
            is not CodeViolationProofBasis.WITNESS_CONJUNCTION
            or record.control_assessment.status is not CodeControlStatus.SYNTAX_WITNESS
            or record.constraint.witness is None
        ):
            raise VerifierContractError(
                "Violation SAT requires an owned syntax witness."
            )
        finding = ProjectCodeFinding(
            "",
            record,
            control.code_evidence.context,
            record.control_assessment.source_assessment.flow.completeness,
            PROJECT_CODE_VIOLATION_ASSUMPTIONS,
            PROJECT_CODE_VIOLATION_LIMITATIONS,
        )
        findings.append(replace(finding, finding_id=project_code_finding_id(finding)))
    value = ProjectCodeVerificationResult(
        PROJECT_CODE_VERIFICATION_SCHEMA,
        "",
        PROJECT_CODE_VIOLATION_POLICY,
        control,
        records,
        tuple(findings),
        MultiHopCompleteness.PARTIAL,
        PROJECT_CODE_VIOLATION_ASSUMPTIONS,
        PROJECT_CODE_VIOLATION_LIMITATIONS,
    )
    return replace(value, result_id=project_code_verification_result_id(value))
