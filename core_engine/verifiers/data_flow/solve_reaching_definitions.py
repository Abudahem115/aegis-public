"""Bounded deterministic fixed-point solver for local reaching definitions."""

from collections import deque

from ...exceptions import DataFlowConstructionError, VerifierResourceLimitError
from ..cfg import (
    CFGEdge,
    CFGEdgeKind,
    CFGNodeKind,
    FunctionCFG,
    validate_function_cfg,
)
from .definition_kind import DefinitionKind
from .limits import (
    MAX_DATA_FLOW_STATE_PAIRS_PER_FUNCTION,
    MAX_DATA_FLOW_WORKLIST_STEPS_PER_FUNCTION,
    MAX_REACHING_EDGES_PER_FUNCTION,
)
from .reaching_definition import ReachingDefinition
from .reaching_definition_order_key import reaching_definition_order_key
from .variable_definition import VariableDefinition
from .variable_use import VariableUse


def solve_reaching_definitions(
    graph: FunctionCFG,
    definitions: tuple[VariableDefinition, ...],
    uses: tuple[VariableUse, ...],
) -> tuple[ReachingDefinition, ...]:
    """Solve may-reaching local definitions over entry-reachable CFG nodes."""

    validate_function_cfg(graph)
    node_ids = {node.node_id for node in graph.nodes}
    if any(value.cfg_node_id not in node_ids for value in definitions + uses):
        raise DataFlowConstructionError(
            "Data-flow fact references a CFG node outside its function."
        )
    outgoing_edges: dict[str, list[CFGEdge]] = {node_id: [] for node_id in node_ids}
    incoming_edges: dict[str, list[CFGEdge]] = {node_id: [] for node_id in node_ids}
    for edge in graph.edges:
        outgoing_edges[edge.source_node_id].append(edge)
        incoming_edges[edge.target_node_id].append(edge)
    reachable: set[str] = set()
    pending = deque((graph.entry_node_id,))
    while pending:
        node_id = pending.popleft()
        if node_id in reachable:
            continue
        reachable.add(node_id)
        pending.extend(edge.target_node_id for edge in outgoing_edges[node_id])
    definition_by_id = {value.definition_id: value for value in definitions}
    definitions_by_name: dict[str, set[str]] = {}
    generated_by_node: dict[str, set[str]] = {}
    for value in definitions:
        definitions_by_name.setdefault(value.name, set()).add(value.definition_id)
        generated_by_node.setdefault(value.cfg_node_id, set()).add(value.definition_id)
    incoming_by_node = {node_id: set[str]() for node_id in reachable}
    outgoing_by_edge = {
        edge: set[str]()
        for edge in graph.edges
        if edge.source_node_id in reachable and edge.target_node_id in reachable
    }
    node_kind_by_id = {node.node_id: node.kind for node in graph.nodes}
    ordered_reachable = tuple(
        node.node_id for node in graph.nodes if node.node_id in reachable
    )
    worklist = deque(ordered_reachable)
    queued = set(ordered_reachable)
    state_pairs = 0
    steps = 0
    while worklist:
        steps += 1
        if steps > MAX_DATA_FLOW_WORKLIST_STEPS_PER_FUNCTION:
            raise VerifierResourceLimitError(
                "Data-flow fixed-point worklist budget exceeded.",
                (
                    f"Limit: {MAX_DATA_FLOW_WORKLIST_STEPS_PER_FUNCTION}; "
                    f"definition: {graph.definition_id}."
                ),
            )
        node_id = worklist.popleft()
        queued.remove(node_id)
        new_in: set[str] = set()
        for edge in incoming_edges[node_id]:
            if edge in outgoing_by_edge:
                new_in.update(outgoing_by_edge[edge])
        generated = generated_by_node.get(node_id, set())
        killed: set[str] = set()
        for definition_id in generated:
            # A container write is a weak update. `d[k] = v` and
            # `values.append(v)` change what the name holds without rebinding
            # it, so everything already stored under that name still reaches.
            # Killing here would clear `values = [tainted()]` on the next
            # `values.append('x')`.
            if definition_by_id[definition_id].kind is DefinitionKind.CONTAINER_MUTATION:
                continue
            killed.update(definitions_by_name[definition_by_id[definition_id].name])
        standard_out = (new_in - killed) | generated
        old_in = incoming_by_node[node_id]
        edge_outputs: list[tuple[CFGEdge, set[str]]] = []
        outputs_changed = False
        for edge in outgoing_edges[node_id]:
            if edge not in outgoing_by_edge:
                continue
            new_out = (
                new_in
                if edge.kind is CFGEdgeKind.EXCEPT
                or (node_kind_by_id[node_id] is CFGNodeKind.ITERATOR_NEXT
                and edge.kind is CFGEdgeKind.EXHAUSTED
                and any(
                    definition_by_id[value].kind is DefinitionKind.ITERATION_TARGET
                    for value in generated
                ))
                else standard_out
            )
            edge_outputs.append((edge, new_out))
            if new_out != outgoing_by_edge[edge]:
                outputs_changed = True
        if new_in == old_in and not outputs_changed:
            continue
        state_pairs += len(new_in) - len(old_in)
        for edge, new_out in edge_outputs:
            state_pairs += len(new_out) - len(outgoing_by_edge[edge])
        if state_pairs > MAX_DATA_FLOW_STATE_PAIRS_PER_FUNCTION:
            raise VerifierResourceLimitError(
                "Data-flow fixed-point state budget exceeded.",
                (
                    f"Limit: {MAX_DATA_FLOW_STATE_PAIRS_PER_FUNCTION}; "
                    f"definition: {graph.definition_id}."
                ),
            )
        incoming_by_node[node_id] = new_in
        for edge, new_out in edge_outputs:
            if new_out == outgoing_by_edge[edge]:
                continue
            outgoing_by_edge[edge] = new_out
            successor_id = edge.target_node_id
            if successor_id not in queued:
                worklist.append(successor_id)
                queued.add(successor_id)
    relations: list[ReachingDefinition] = []
    for use in uses:
        if use.cfg_node_id not in reachable:
            continue
        for definition_id in sorted(incoming_by_node[use.cfg_node_id]):
            if definition_by_id[definition_id].name == use.name:
                relations.append(ReachingDefinition(use.use_id, definition_id))
                if len(relations) > MAX_REACHING_EDGES_PER_FUNCTION:
                    raise VerifierResourceLimitError(
                        "Reaching-definition relation budget exceeded.",
                        (
                            f"Limit: {MAX_REACHING_EDGES_PER_FUNCTION}; "
                            f"definition: {graph.definition_id}."
                        ),
                    )
    return tuple(sorted(relations, key=reaching_definition_order_key))
