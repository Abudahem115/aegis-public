"""Deterministic sort key for InterproceduralRuleCandidate."""

from .interprocedural_rule_candidate import InterproceduralRuleCandidate


def interprocedural_rule_candidate_order_key(
    candidate: InterproceduralRuleCandidate,
) -> tuple[str, str]:
    """Sort key for InterproceduralRuleCandidate."""

    return (candidate.evidence.multi_hop_flow.flow_id, candidate.candidate_id)
