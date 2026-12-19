"""Immutable candidate-local finding within one declared modeled scope."""

from dataclasses import dataclass

from .finding_assessment import FindingAssessment
from .finding_evidence import FindingEvidence
from .finding_scope import FindingScope


@dataclass(frozen=True, slots=True)
class Finding:
    """Describe one witnessed SAT rule result without a project verdict."""

    finding_schema_version: str
    finding_id: str
    rule_id: str
    rule_version: str
    cwe_id: str
    candidate_id: str
    message: str
    assessment: FindingAssessment
    scope: FindingScope
    evidence: FindingEvidence
