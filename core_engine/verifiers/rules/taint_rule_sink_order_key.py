"""Deterministic ordering for taint-rule sink selections."""

from .taint_rule_sink import TaintRuleSink


def taint_rule_sink_order_key(
    value: TaintRuleSink,
) -> tuple[tuple[str, ...], tuple[int, ...]]:
    """Order sink selections by exact target and argument positions."""

    return value.target_path, value.argument_indices
