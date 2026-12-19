"""Serialize one retained interprocedural candidate solver decision.

This is the record that makes SAT/UNSAT/UNKNOWN attribution possible: an
abstention here is visible as an explicit solver_result, not inferred from
the absence of a Finding.
"""

from typing import Any

from core_engine.verifiers.project_verification import (
    InterproceduralCandidateEvaluation,
)

from .constraint_evaluation_evidence import constraint_evaluation_evidence


def candidate_evaluation_evidence(
    evaluation: InterproceduralCandidateEvaluation,
) -> dict[str, Any]:
    """Return both solver outcomes plus the neutralization verdict."""

    return {
        "candidate_id": evaluation.candidate_id,
        "rule_id": evaluation.rule_id,
        "rule_version": evaluation.rule_version,
        "cwe_id": evaluation.cwe_id,
        "path_evaluation": constraint_evaluation_evidence(evaluation.path_evaluation),
        "violation_evaluation": constraint_evaluation_evidence(
            evaluation.violation_evaluation
        ),
        "neutralization_outcome": evaluation.neutralization_outcome.value,
        "produced_finding": evaluation.produced_finding,
    }
