"""Build Python and/or short-circuit control flow."""

from tree_sitter import Node

from ....exceptions import CFGConstructionError
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_condition_exits import PythonConditionExits
from .python_pending_edge import PythonPendingEdge


def build_python_boolean_condition(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
    depth: int,
) -> PythonConditionExits:
    """Evaluate the right operand only along the language-defined branch."""

    from .build_python_condition import build_python_condition

    left = node.child_by_field_name("left")
    operator = node.child_by_field_name("operator")
    right = node.child_by_field_name("right")
    if left is None or operator is None or right is None:
        raise CFGConstructionError(
            "Pinned Python grammar omitted required boolean-operator fields.",
            f"Byte: {node.start_byte}.",
        )
    left_exits = build_python_condition(state, left, incoming, depth + 1)
    if operator.type == "and":
        right_exits = build_python_condition(
            state,
            right,
            left_exits.true,
            depth + 1,
        )
        return PythonConditionExits(
            entry_node_id=left_exits.entry_node_id,
            true=right_exits.true,
            false=left_exits.false + right_exits.false,
        )
    if operator.type == "or":
        right_exits = build_python_condition(
            state,
            right,
            left_exits.false,
            depth + 1,
        )
        return PythonConditionExits(
            entry_node_id=left_exits.entry_node_id,
            true=left_exits.true + right_exits.true,
            false=right_exits.false,
        )
    raise CFGConstructionError(
        "Pinned Python grammar returned an unsupported boolean operator.",
        f"Operator: {operator.type}; byte: {operator.start_byte}.",
    )
