"""Stable semantic fingerprint for one interprocedural candidate-local finding."""

from ..contracts import logical_finding_id
from ..interprocedural_rules import InterproceduralRuleCandidate
from ..interprocedural_violations import InterproceduralCandidateViolationConstraint
from ..rules import TaintRuleDefinition
from .constants import INTERPROCEDURAL_FINDING_SCHEMA_VERSION


def interprocedural_candidate_finding_id(
    rule: TaintRuleDefinition,
    candidate: InterproceduralRuleCandidate,
    constraint: InterproceduralCandidateViolationConstraint,
) -> str:
    """Identify the logical finding independently from solver implementation."""

    return logical_finding_id(
        INTERPROCEDURAL_FINDING_SCHEMA_VERSION,
        rule.rule_id,
        rule.rule_version,
        rule.cwe_id,
        candidate.candidate_id,
        constraint.constraint_id,
        constraint.source_sha256,
        candidate.evidence.multi_hop_flow.sink_span,
    )
