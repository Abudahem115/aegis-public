"""Locate the copied CFG node that owns one candidate sink call."""

from ...exceptions import ConstraintEncodingError
from ..cfg import CFGNode, CFGNodeKind, FunctionCFG
from ..rules import RuleCandidate
from .candidate_sink_cfg_node_order_key import candidate_sink_cfg_node_order_key


def find_candidate_sink_cfg_node(
    graph: FunctionCFG,
    candidate: RuleCandidate,
) -> CFGNode:
    """Select the smallest concrete CFG node containing the sink span."""

    candidates = tuple(
        node
        for node in graph.nodes
        if node.kind not in {CFGNodeKind.ENTRY, CFGNodeKind.EXIT}
        and node.span.start_byte <= candidate.sink_span.start_byte
        and candidate.sink_span.end_byte <= node.span.end_byte
    )
    if not candidates:
        raise ConstraintEncodingError(
            "Rule candidate sink has no containing CFG node.",
            f"Candidate: {candidate.candidate_id}.",
        )
    return min(candidates, key=candidate_sink_cfg_node_order_key)
