"""Compute CFG nodes reachable from one function entry."""

from collections import deque

from ...cfg import FunctionCFG


def python_taint_reachable_cfg_node_ids(
    graph: FunctionCFG,
) -> frozenset[str]:
    """Return the bounded entry-reachable CFG node identity set."""

    outgoing: dict[str, list[str]] = {node.node_id: [] for node in graph.nodes}
    for edge in graph.edges:
        outgoing[edge.source_node_id].append(edge.target_node_id)
    reachable: set[str] = set()
    pending = deque((graph.entry_node_id,))
    while pending:
        node_id = pending.popleft()
        if node_id in reachable:
            continue
        reachable.add(node_id)
        pending.extend(outgoing[node_id])
    return frozenset(reachable)
