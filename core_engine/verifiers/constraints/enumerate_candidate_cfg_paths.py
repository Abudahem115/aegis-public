"""Bounded deterministic discovery of relevant entry-to-sink CFG paths."""

from ..cfg import CFGEdge, FunctionCFG
from ..cfg.cfg_edge_order_key import cfg_edge_order_key
from .candidate_cfg_path_order_key import candidate_cfg_path_order_key
from .candidate_cfg_paths import CandidateCFGPaths
from .limits import (
    MAX_CANDIDATE_PATHS,
    MAX_CFG_NODES_PER_CANDIDATE_PATH,
    MAX_CFG_TRANSITION_INSPECTIONS,
)


def enumerate_candidate_cfg_paths(
    graph: FunctionCFG,
    sink_cfg_node_id: str,
) -> CandidateCFGPaths:
    """Enumerate every bounded simple relevant path or return explicit UNKNOWN."""

    incoming: dict[str, list[str]] = {node.node_id: [] for node in graph.nodes}
    outgoing: dict[str, list[CFGEdge]] = {node.node_id: [] for node in graph.nodes}
    for edge in graph.edges:
        incoming[edge.target_node_id].append(edge.source_node_id)
        outgoing[edge.source_node_id].append(edge)
    can_reach_sink = {sink_cfg_node_id}
    pending_reverse = [sink_cfg_node_id]
    reverse_inspections = 0
    while pending_reverse:
        node_id = pending_reverse.pop()
        for predecessor_id in sorted(incoming[node_id]):
            reverse_inspections += 1
            if reverse_inspections > MAX_CFG_TRANSITION_INSPECTIONS:
                return CandidateCFGPaths((), ("path_transition_budget_exceeded",))
            if predecessor_id not in can_reach_sink:
                can_reach_sink.add(predecessor_id)
                pending_reverse.append(predecessor_id)
    if graph.entry_node_id not in can_reach_sink:
        return CandidateCFGPaths((), ("candidate_sink_not_entry_reachable",))
    for edges in outgoing.values():
        edges.sort(key=cfg_edge_order_key)
    paths: list[tuple[CFGEdge, ...]] = []
    pending: list[tuple[str, tuple[CFGEdge, ...], frozenset[str]]] = [
        (graph.entry_node_id, (), frozenset({graph.entry_node_id}))
    ]
    transition_inspections = reverse_inspections
    cyclic_relevant_edge = False
    while pending:
        node_id, path_edges, visited = pending.pop()
        if node_id == sink_cfg_node_id:
            paths.append(path_edges)
            if len(paths) > MAX_CANDIDATE_PATHS:
                return CandidateCFGPaths((), ("candidate_path_budget_exceeded",))
            continue
        relevant_edges: tuple[CFGEdge, ...] = tuple(
            edge for edge in outgoing[node_id] if edge.target_node_id in can_reach_sink
        )
        for edge in reversed(relevant_edges):
            transition_inspections += 1
            if transition_inspections > MAX_CFG_TRANSITION_INSPECTIONS:
                return CandidateCFGPaths((), ("path_transition_budget_exceeded",))
            if edge.target_node_id in visited:
                cyclic_relevant_edge = True
                continue
            if len(path_edges) + 2 > MAX_CFG_NODES_PER_CANDIDATE_PATH:
                return CandidateCFGPaths((), ("candidate_path_node_budget_exceeded",))
            pending.append(
                (
                    edge.target_node_id,
                    (*path_edges, edge),
                    visited | {edge.target_node_id},
                )
            )
    if not paths:
        # A back edge was skipped and nothing else reached the sink, so there
        # is no formula at all -- not a partial one.
        if cyclic_relevant_edge:
            return CandidateCFGPaths((), ("cyclic_candidate_path_not_encoded",))
        return CandidateCFGPaths((), ("candidate_path_not_discovered",))
    ordered_paths = tuple(sorted(paths, key=candidate_cfg_path_order_key))
    # The simple paths are real whether or not a back edge was skipped, and
    # they used to be discarded along with it. What the skip costs is
    # exhaustiveness, and the caller is told so rather than told nothing.
    return CandidateCFGPaths(ordered_paths, (), cyclic_relevant_edge)
