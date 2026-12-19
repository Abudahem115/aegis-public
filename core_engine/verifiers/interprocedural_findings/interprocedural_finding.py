"""Immutable interprocedural candidate-local finding within one declared scope."""

from dataclasses import dataclass

from ..contracts import FindingAssessment
from .interprocedural_finding_evidence import InterproceduralFindingEvidence
from .interprocedural_finding_scope import InterproceduralFindingScope


@dataclass(frozen=True, slots=True)
class InterproceduralFinding:
    """Describe one witnessed cross-function SAT rule result, no project verdict."""

    finding_schema_version: str
    finding_id: str
    rule_id: str
    rule_version: str
    cwe_id: str
    candidate_id: str
    message: str
    assessment: FindingAssessment
    scope: InterproceduralFindingScope
    evidence: InterproceduralFindingEvidence
