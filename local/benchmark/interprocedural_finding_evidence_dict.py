"""Serialize one InterproceduralFinding: identity, location, and assessment.

Deliberately omits the finding's witness path literals and neutralization
evidence. Those carry engine-internal encodings of analyzed expressions and
are not needed to score a benchmark outcome, which turns only on "which CWE
was reported, at which module and span, with what assessment".
"""

from typing import Any

from core_engine.verifiers.interprocedural_findings import InterproceduralFinding

from .source_span_evidence import source_span_evidence
from .target_path_evidence import target_path_evidence


def interprocedural_finding_evidence_dict(
    finding: InterproceduralFinding,
) -> dict[str, Any]:
    """Return the allow-listed finding fields, never source text."""

    evidence = finding.evidence
    return {
        "finding_id": finding.finding_id,
        "rule_id": finding.rule_id,
        "rule_version": finding.rule_version,
        "cwe_id": finding.cwe_id,
        "candidate_id": finding.candidate_id,
        "assessment": {
            "assessment_id": finding.assessment.assessment_id,
            "verification_basis": finding.assessment.verification_basis.value,
            "completeness": finding.assessment.completeness.value,
            "constraint_id": finding.assessment.constraint_id,
            "formula_sha256": finding.assessment.formula_sha256,
            "solver_name": finding.assessment.solver_name,
            "solver_version": finding.assessment.solver_version,
            "solver_timeout_ms": finding.assessment.solver_timeout_ms,
            "solver_resource_limit": finding.assessment.solver_resource_limit,
        },
        "source_module_id": evidence.source_module_id,
        "source_span": source_span_evidence(evidence.source_span),
        "source_target_path": target_path_evidence(evidence.source_target_path),
        "sink_module_id": evidence.sink_module_id,
        "sink_span": source_span_evidence(evidence.sink_span),
        "sink_target_path": target_path_evidence(evidence.sink_target_path),
        "sink_argument_index": evidence.sink_argument_index,
        "call_chain_hop_count": evidence.call_chain.hop_count,
        "neutralization_outcome": finding.scope.neutralization_outcome,
    }
