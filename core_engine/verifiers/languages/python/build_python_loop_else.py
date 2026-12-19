"""Build the normal-exhaustion else clause of one Python loop."""

from tree_sitter import Node

from ....exceptions import CFGConstructionError
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_loop_else(
    state: PythonCFGBuilderState,
    loop_node: Node,
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Route only normal loop termination through an optional else body."""

    from .build_python_block import build_python_block

    alternatives = tuple(loop_node.children_by_field_name("alternative"))
    if not alternatives:
        return incoming
    if len(alternatives) != 1 or alternatives[0].type != "else_clause":
        raise CFGConstructionError(
            "Pinned Python grammar returned malformed loop alternatives.",
            f"Count: {len(alternatives)}; byte: {loop_node.start_byte}.",
        )
    body = alternatives[0].child_by_field_name("body")
    if body is None:
        raise CFGConstructionError(
            "Pinned Python grammar omitted a loop else body.",
            f"Byte: {alternatives[0].start_byte}.",
        )
    return build_python_block(state, body, incoming)
