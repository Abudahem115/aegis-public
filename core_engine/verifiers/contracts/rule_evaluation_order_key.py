"""Explicit deterministic ordering for rule evaluations."""

from .rule_evaluation import RuleEvaluation


def rule_evaluation_order_key(value: RuleEvaluation) -> tuple[str, str, str]:
    """Order rules by their stable versioned identifier."""

    return value.rule_id, value.rule_version, value.cwe_id
