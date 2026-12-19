"""Deterministic sort key for InterproceduralRuleExclusion."""

from .interprocedural_rule_exclusion import InterproceduralRuleExclusion


def interprocedural_rule_exclusion_order_key(
    exclusion: InterproceduralRuleExclusion,
) -> tuple[str, str]:
    """Sort key for InterproceduralRuleExclusion."""

    return (exclusion.evidence_id, exclusion.reason.value)
