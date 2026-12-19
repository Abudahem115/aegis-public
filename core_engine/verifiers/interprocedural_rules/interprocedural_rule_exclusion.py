"""Immutable record that one evidence entry was confidently ruled out."""

from dataclasses import dataclass

from .interprocedural_rule_exclusion_reason import InterproceduralRuleExclusionReason


@dataclass(frozen=True, slots=True)
class InterproceduralRuleExclusion:
    """Explain why one MultiHopProcessEvidence did not become a candidate."""

    exclusion_id: str
    evidence_id: str
    reason: InterproceduralRuleExclusionReason
