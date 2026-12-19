"""Deterministic non-verdict message for one rule candidate."""

from .taint_rule_definition import TaintRuleDefinition


def taint_rule_candidate_message(rule: TaintRuleDefinition) -> str:
    """Describe classification without using finding or vulnerability wording."""

    return f"Possible {rule.cwe_id} candidate: {rule.title}."
