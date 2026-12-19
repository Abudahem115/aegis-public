"""Immutable pre-solver interprocedural security-rule candidate."""

from dataclasses import dataclass

from ..interprocedural_multihop_process_evidence import MultiHopProcessEvidence


@dataclass(frozen=True, slots=True)
class InterproceduralRuleCandidate:
    """Classify one MultiHopProcessEvidence for a rule without solver proof."""

    candidate_id: str
    rule_id: str
    rule_version: str
    cwe_id: str
    evidence: MultiHopProcessEvidence
    message: str
