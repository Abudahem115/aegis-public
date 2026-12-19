"""Stable identity for one InterproceduralRuleExclusion."""

from .interprocedural_rule_exclusion_reason import InterproceduralRuleExclusionReason


def interprocedural_rule_exclusion_id(
    evidence_id: str,
    reason: InterproceduralRuleExclusionReason,
) -> str:
    """Bind exclusion identity to the exact evidence and reason."""

    return f"{evidence_id}:{reason.value}"
