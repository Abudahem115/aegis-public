"""Assemble the complete opt-in benchmark evidence block.

Every field emitted below is named explicitly, by hand, in this package.
That is the point: a generic dataclass walker would republish any field a
future contract change adds to the engine's internals -- including source
text or host paths -- without anyone reviewing the disclosure. Adding a
field to this schema must be a deliberate edit here.

The intraprocedural VerificationResult is summarized rather than serialized
whole. Its findings duplicate what derive_security_verdict already reports
in the public schema, and its evaluation tree carries encoded expression
internals that benchmark scoring does not use.
"""

from typing import Any

from core_engine.verifiers.project_verification import ProjectVerificationResult

from .candidate_evaluation_evidence import candidate_evaluation_evidence
from .constants import (
    BENCHMARK_EVIDENCE_SCHEMA_VERSION,
    MAX_EVIDENCE_CANDIDATE_EVALUATIONS,
    MAX_EVIDENCE_COVERAGE_RESULTS,
    MAX_EVIDENCE_FINDINGS,
    MAX_EVIDENCE_LIMITATIONS,
    MAX_EVIDENCE_MODULES,
    MAX_EVIDENCE_RULE_RESULTS,
)
from .family_coverage_evidence_dict import family_coverage_evidence_dict
from .interprocedural_finding_evidence_dict import interprocedural_finding_evidence_dict
from .limitation_evidence import limitation_evidence
from .rule_result_evidence import rule_result_evidence


def project_verification_benchmark_evidence(
    result: ProjectVerificationResult, project_root: str
) -> dict[str, Any]:
    """Return the bounded, allow-listed evidence view of one verification run."""

    modules = result.project_input.modules[:MAX_EVIDENCE_MODULES]
    rule_results = result.rule_results[:MAX_EVIDENCE_RULE_RESULTS]
    evaluations = result.candidate_evaluations[:MAX_EVIDENCE_CANDIDATE_EVALUATIONS]
    findings = result.findings[:MAX_EVIDENCE_FINDINGS]
    coverage_results = result.family_coverage_results[:MAX_EVIDENCE_COVERAGE_RESULTS]
    limitations = result.limitations[:MAX_EVIDENCE_LIMITATIONS]
    intraprocedural = result.verification_result
    return {
        "schema_version": BENCHMARK_EVIDENCE_SCHEMA_VERSION,
        "result_schema_version": result.result_schema_version,
        "result_id": result.result_id,
        "config_id": result.config_id,
        "multi_hop_result_id": result.multi_hop_result_id,
        "completeness": result.completeness.value,
        "execution_status": result.execution_status.value,
        "project_input": {
            "input_id": result.project_input.input_id,
            "language_id": result.project_input.language_id.value,
            "modules": [
                {
                    "module_id": module.module_id,
                    "source_sha256": module.source_sha256,
                }
                for module in modules
            ],
            "module_count": len(result.project_input.modules),
            "modules_truncated": len(result.project_input.modules) > len(modules),
        },
        "rule_results": [rule_result_evidence(value) for value in rule_results],
        "rule_results_truncated": len(result.rule_results) > len(rule_results),
        "candidate_evaluations": [
            candidate_evaluation_evidence(value) for value in evaluations
        ],
        "candidate_evaluation_count": len(result.candidate_evaluations),
        "candidate_evaluations_truncated": (
            len(result.candidate_evaluations) > len(evaluations)
        ),
        "findings": [
            interprocedural_finding_evidence_dict(value) for value in findings
        ],
        "finding_count": len(result.findings),
        "findings_truncated": len(result.findings) > len(findings),
        "family_coverage_results": [
            family_coverage_evidence_dict(value, project_root)
            for value in coverage_results
        ],
        "family_coverage_result_count": len(result.family_coverage_results),
        "family_coverage_results_truncated": (
            len(result.family_coverage_results) > len(coverage_results)
        ),
        "limitations": [limitation_evidence(value) for value in limitations],
        "limitation_count": len(result.limitations),
        "limitations_truncated": len(result.limitations) > len(limitations),
        "intraprocedural_summary": (
            None
            if intraprocedural is None
            else {
                "result_id": intraprocedural.result_id,
                "execution_status": intraprocedural.execution_status.value,
                "finding_count": len(intraprocedural.findings),
                "rule_evaluation_count": len(intraprocedural.rule_evaluations),
            }
        ),
    }
