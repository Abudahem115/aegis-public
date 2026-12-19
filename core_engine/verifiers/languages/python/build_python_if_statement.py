"""Build the initial Python if/else CFG shape."""

from tree_sitter import Node

from ....exceptions import CFGConstructionError
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_if_statement(
    state: PythonCFGBuilderState,
    node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Build an if/elif/else chain with explicit branch-specific transfers."""

    from .build_python_block import build_python_block
    from .build_python_condition import build_python_condition

    condition = node.child_by_field_name("condition")
    consequence = node.child_by_field_name("consequence")
    if condition is None or consequence is None:
        raise CFGConstructionError(
            "Pinned Python grammar omitted required if-statement fields.",
            f"Byte: {node.start_byte}.",
        )
    condition_exits = build_python_condition(state, condition, incoming)
    true_exits = build_python_block(
        state,
        consequence,
        condition_exits.true,
    )
    from .build_python_alternative_chain import build_python_alternative_chain

    alternatives = tuple(node.children_by_field_name("alternative"))
    false_exits = build_python_alternative_chain(
        state,
        alternatives,
        condition_exits.false,
    )
    return true_exits + false_exits
