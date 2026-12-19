"""Deterministic SHA-256 ID generator for ProjectVerificationResult."""

import json
from hashlib import sha256

from ..contracts import VerificationExecutionStatus, VerificationResult
from ..family_coverage import PythonFamilyCoverageResult
from ..interprocedural_findings import InterproceduralFinding
from ..interprocedural_rules import InterproceduralRuleResult
from .constraint_evaluation_identity_payload import (
    constraint_evaluation_identity_payload,
)
from .interprocedural_candidate_evaluation import InterproceduralCandidateEvaluation
from .project_verification_completeness import ProjectVerificationCompleteness
from .project_verification_input import ProjectVerificationInput
from .project_verification_limitation import ProjectVerificationLimitation


def project_verification_result_id(
    result_schema_version: str,
    config_id: str,
    project_input: ProjectVerificationInput,
    multi_hop_result_id: str | None,
    rule_results: tuple[InterproceduralRuleResult, ...],
    candidate_evaluations: tuple[InterproceduralCandidateEvaluation, ...],
    findings: tuple[InterproceduralFinding, ...],
    verification_result: VerificationResult | None,
    family_coverage_results: tuple[PythonFamilyCoverageResult, ...],
    limitations: tuple[ProjectVerificationLimitation, ...],
    completeness: ProjectVerificationCompleteness,
    execution_status: VerificationExecutionStatus,
) -> str:
    """Generate canonical SHA-256 identifier for ProjectVerificationResult."""

    payload = {
        "result_schema_version": result_schema_version,
        "config_id": config_id,
        "project_input_id": project_input.input_id,
        "multi_hop_result_id": multi_hop_result_id,
        "rule_results": [r.result_id for r in rule_results],
        # Every field is committed, not a chosen subset: the solver's name and
        # version, the exact formula digest, and the rule identity all change
        # what this result means, so none of them may be swapped while the id
        # stays valid. Two runs that abstained for different reasons (UNSAT vs
        # UNKNOWN) are likewise not the same result, even with no Finding.
        "candidate_evaluations": [
            {
                "candidate_id": evaluation.candidate_id,
                "rule_id": evaluation.rule_id,
                "rule_version": evaluation.rule_version,
                "cwe_id": evaluation.cwe_id,
                "neutralization_outcome": evaluation.neutralization_outcome.value,
                "produced_finding": evaluation.produced_finding,
                "path_evaluation": constraint_evaluation_identity_payload(
                    evaluation.path_evaluation
                ),
                "violation_evaluation": constraint_evaluation_identity_payload(
                    evaluation.violation_evaluation
                ),
            }
            for evaluation in candidate_evaluations
        ],
        "findings": [f.finding_id for f in findings],
        "verification_result_id": (
            verification_result.result_id if verification_result is not None else None
        ),
        "family_coverage_result_ids": [
            result.result_id for result in family_coverage_results
        ],
        "limitations": [limitation.limitation_id for limitation in limitations],
        "completeness": completeness.value,
        "execution_status": execution_status.value,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
