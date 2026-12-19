"""Explicit deterministic ordering for InterproceduralCandidateEvaluation."""

from .interprocedural_candidate_evaluation import InterproceduralCandidateEvaluation


def interprocedural_candidate_evaluation_order_key(
    value: InterproceduralCandidateEvaluation,
) -> tuple[str, str, str, str]:
    """Order retained solver outcomes without relying on evaluation order."""

    return (
        value.rule_id,
        value.rule_version,
        value.cwe_id,
        value.candidate_id,
    )
