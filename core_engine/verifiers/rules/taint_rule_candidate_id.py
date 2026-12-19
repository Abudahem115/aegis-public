"""Stable identity for one rule/taint-flow candidate."""

from .taint_rule_definition import TaintRuleDefinition


def taint_rule_candidate_id(
    rule: TaintRuleDefinition,
    taint_flow_id: str,
) -> str:
    """Bind candidate identity to the exact rule version and flow."""

    return f"{rule.rule_id}@{rule.rule_version}:{taint_flow_id}"
