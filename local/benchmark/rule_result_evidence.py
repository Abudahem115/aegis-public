"""Serialize one pre-solver InterproceduralRuleResult and its exclusions.

Candidates themselves are not repeated here: each one already appears in
candidate_evaluations with its solver decision attached. What this adds is
the coverage side -- which evidence entries were ruled out before any solver
ran, and why.
"""

from typing import Any

from core_engine.verifiers.interprocedural_rules import InterproceduralRuleResult

from .constants import MAX_EVIDENCE_EXCLUSIONS_PER_RULE


def rule_result_evidence(result: InterproceduralRuleResult) -> dict[str, Any]:
    """Return rule identity, execution status, and bounded exclusion reasons."""

    exclusions = result.exclusions[:MAX_EVIDENCE_EXCLUSIONS_PER_RULE]
    return {
        "result_id": result.result_id,
        "rule_id": result.rule_id,
        "rule_version": result.rule_version,
        "cwe_id": result.cwe_id,
        "execution_status": result.execution_status.value,
        "candidate_ids": [
            candidate.candidate_id for candidate in result.candidates
        ],
        "candidate_count": len(result.candidates),
        "exclusions": [
            {
                "exclusion_id": exclusion.exclusion_id,
                "evidence_id": exclusion.evidence_id,
                "reason": exclusion.reason.value,
            }
            for exclusion in exclusions
        ],
        "exclusion_count": len(result.exclusions),
        "exclusions_truncated": len(result.exclusions) > len(exclusions),
        "uncertainty_count": len(result.uncertainties),
    }
