"""Explicit deterministic ordering for ProjectVerificationResult.rule_results."""

from ..interprocedural_rules import InterproceduralRuleResult


def project_verification_result_rule_result_order_key(
    rule_result: InterproceduralRuleResult,
) -> tuple[str, str]:
    """Order rule results by exact rule identity."""

    return rule_result.rule_id, rule_result.rule_version
