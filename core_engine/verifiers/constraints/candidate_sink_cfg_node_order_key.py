"""Deterministic containment ordering for candidate sink CFG nodes."""

from ..cfg import CFGNode


def candidate_sink_cfg_node_order_key(value: CFGNode) -> tuple[int, int, str]:
    """Prefer the smallest containing node, then stable source identity."""

    return (
        value.span.end_byte - value.span.start_byte,
        value.span.start_byte,
        value.node_id,
    )
