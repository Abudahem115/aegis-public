"""Exhaustive preview projection with explicit conditional policy provenance."""

from typing import Any

from core_engine.exceptions import VerifierContractError
from core_engine.verifiers.interprocedural_multihop import MultiHopCompleteness
from core_engine.verifiers.project_code_execution.project_code_path_constants import (
    MAX_PROJECT_CODE_PATH_ASSESSMENTS,
)
from core_engine.verifiers.project_code_violation.project_code_verification_result import (
    ProjectCodeVerificationResult,
)

from .constants import PROJECT_CODE_PREVIEW_SCHEMA
from .project_code_record_to_dict import project_code_record_to_dict


def project_code_result_to_dict(
    result: ProjectCodeVerificationResult, module_paths: dict[str, str]
) -> dict[str, Any]:
    if (
        result.completeness is not MultiHopCompleteness.PARTIAL
        or len(result.records) > MAX_PROJECT_CODE_PATH_ASSESSMENTS
    ):
        raise VerifierContractError(
            "Project-code preview cannot truncate its record inventory."
        )
    context = result.source_control_evidence.code_evidence.context
    return {
        "schema_version": PROJECT_CODE_PREVIEW_SCHEMA,
        "result_schema_version": result.schema_version,
        "result_id": result.result_id,
        "policy": {
            "id": result.policy.policy_id,
            "version": result.policy.policy_version,
            "cwe_id": result.policy.cwe_id,
            "statement": result.policy.statement,
            "development_only": result.policy.development_only,
        },
        "context": {
            "id": context.context_id,
            "version": context.context_version,
            "runtime_profile": context.runtime_profile,
        },
        "completeness": "partial",
        "source_control_evidence_id": result.source_control_evidence.evidence_id,
        "assumptions": list(result.assumptions),
        "limitations": list(result.limitations),
        "record_count": len(result.records),
        "records_truncated": False,
        "records": [
            project_code_record_to_dict(record, module_paths)
            for record in result.records
        ],
        "finding_count": len(result.findings),
        "findings": [
            {
                "finding_id": finding.finding_id,
                "flow_id": finding.record.control_assessment.source_assessment.flow.flow_id,
                "constraint_id": finding.record.constraint.constraint_id,
                "upstream_completeness": finding.completeness.value,
            }
            for finding in result.findings
        ],
        "projection": "diagnostic_coordinates_and_solver_decisions_not_full_engine_evidence",
    }
