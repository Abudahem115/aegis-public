"""Explicit deterministic ordering for PythonProjectVerificationConfig.rules."""

from ..rules import TaintRuleDefinition


def python_project_verification_config_rule_order_key(
    rule: TaintRuleDefinition,
) -> tuple[str, str]:
    """Order a caller-supplied rule tuple by exact rule identity."""

    return rule.rule_id, rule.rule_version
