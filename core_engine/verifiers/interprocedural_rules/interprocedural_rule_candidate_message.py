"""Deterministic non-verdict message for one interprocedural rule candidate."""

from ..rules import TaintRuleDefinition


def interprocedural_rule_candidate_message(rule: TaintRuleDefinition) -> str:
    """Describe classification without using finding or vulnerability wording."""

    return f"Possible {rule.cwe_id} interprocedural candidate: {rule.title}."
