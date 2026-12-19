"""Stable identity for one interprocedural rule/evidence candidate."""

from ..interprocedural_multihop_process_evidence import MultiHopProcessEvidence
from ..rules import TaintRuleDefinition


def interprocedural_rule_candidate_id(
    rule: TaintRuleDefinition,
    evidence: MultiHopProcessEvidence,
) -> str:
    """Bind candidate identity to the exact rule version and evidence."""

    return f"{rule.rule_id}@{rule.rule_version}:{evidence.evidence_id}"
