"""Deterministic ordering for rule uncertainty."""

from .rule_uncertainty import RuleUncertainty


def rule_uncertainty_order_key(
    value: RuleUncertainty,
) -> tuple[int, int, str, str, str]:
    """Order uncertainty by source and stable semantic identity."""

    return (
        value.span.start_byte,
        value.span.end_byte,
        value.function_definition_id,
        value.syntax_kind,
        value.reason,
    )
