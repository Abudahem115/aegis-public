"""Fail-closed contract verification for InterproceduralRuleExclusion."""

from .interprocedural_rule_exclusion import InterproceduralRuleExclusion
from .interprocedural_rule_exclusion_id import interprocedural_rule_exclusion_id
from .interprocedural_rule_exclusion_reason import InterproceduralRuleExclusionReason


def interprocedural_rule_exclusion_contract_error(
    exclusion: InterproceduralRuleExclusion,
) -> str | None:
    """Validate InterproceduralRuleExclusion invariants."""

    if not isinstance(exclusion, InterproceduralRuleExclusion):
        return f"Expected InterproceduralRuleExclusion, got {type(exclusion).__name__}."
    if not isinstance(exclusion.evidence_id, str) or not exclusion.evidence_id:
        return "InterproceduralRuleExclusion.evidence_id must be a non-empty string."
    if not isinstance(exclusion.reason, InterproceduralRuleExclusionReason):
        return (
            "InterproceduralRuleExclusion.reason must be an "
            "InterproceduralRuleExclusionReason member."
        )

    expected_id = interprocedural_rule_exclusion_id(
        exclusion.evidence_id, exclusion.reason
    )
    if exclusion.exclusion_id != expected_id:
        return (
            f"InterproceduralRuleExclusion.exclusion_id mismatch: "
            f"expected '{expected_id}', got '{exclusion.exclusion_id!r}'."
        )

    return None
