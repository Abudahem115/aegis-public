"""Build one Python condition with exact short-circuit transfers."""

from tree_sitter import Node

from ....exceptions import CFGConstructionError, VerifierResourceLimitError
from ...cfg.limits import MAX_CFG_CONDITION_DEPTH
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_condition_exits import PythonConditionExits
from .python_pending_edge import PythonPendingEdge


def build_python_condition(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
    depth: int = 0,
) -> PythonConditionExits:
    """Recursively normalize and/or/not while treating other expressions atomically."""

    from .build_python_atomic_condition import build_python_atomic_condition
    from .build_python_boolean_condition import build_python_boolean_condition

    if depth > MAX_CFG_CONDITION_DEPTH:
        raise VerifierResourceLimitError(
            "Python CFG condition depth budget exceeded.",
            f"Limit: {MAX_CFG_CONDITION_DEPTH}; definition: {state.definition_id}.",
        )
    if node.type == "boolean_operator":
        return build_python_boolean_condition(state, node, incoming, depth)
    if node.type == "not_operator":
        argument = node.child_by_field_name("argument")
        if argument is None:
            raise CFGConstructionError(
                "Pinned Python grammar omitted a required not argument.",
                f"Byte: {node.start_byte}.",
            )
        argument_exits = build_python_condition(
            state,
            argument,
            incoming,
            depth + 1,
        )
        return PythonConditionExits(
            entry_node_id=argument_exits.entry_node_id,
            true=argument_exits.false,
            false=argument_exits.true,
        )
    if node.type == "parenthesized_expression":
        children = tuple(node.named_children)
        if len(children) != 1:
            raise CFGConstructionError(
                "Pinned Python grammar returned malformed condition parentheses.",
                f"Named children: {len(children)}; byte: {node.start_byte}.",
            )
        return build_python_condition(state, children[0], incoming, depth + 1)
    return build_python_atomic_condition(state, node, incoming)
