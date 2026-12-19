"""Deterministic ordering for copied CFG edge paths."""

from ..cfg import CFGEdge
from ..cfg.cfg_edge_order_key import cfg_edge_order_key


def candidate_cfg_path_order_key(
    path: tuple[CFGEdge, ...],
) -> tuple[tuple[str, str, str], ...]:
    """Order a path by every source, target, and transfer kind."""

    return tuple(cfg_edge_order_key(edge) for edge in path)
