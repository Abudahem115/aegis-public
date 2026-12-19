"""Stable semantic fingerprint for one candidate-local finding."""

from ..contracts import logical_finding_id
from ..rules import RuleCandidate, TaintRuleDefinition
from ..violations import CandidateViolationConstraint
from .constants import FINDING_SCHEMA_VERSION


def candidate_finding_id(
    rule: TaintRuleDefinition,
    candidate: RuleCandidate,
    constraint: CandidateViolationConstraint,
) -> str:
    """Identify the logical finding independently from solver implementation."""

    return logical_finding_id(
        FINDING_SCHEMA_VERSION,
        rule.rule_id,
        rule.rule_version,
        rule.cwe_id,
        candidate.candidate_id,
        constraint.constraint_id,
        constraint.source_sha256,
        candidate.sink_span,
    )
