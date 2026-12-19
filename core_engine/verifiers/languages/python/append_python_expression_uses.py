"""Extract local reads from one Python expression subtree."""

from tree_sitter import Node

from .append_python_variable_use import append_python_variable_use
from .python_data_flow_builder_state import PythonDataFlowBuilderState
from .python_identifier_is_read import python_identifier_is_read


def append_python_expression_uses(
    state: PythonDataFlowBuilderState,
    expression: Node,
    cfg_node_id: str,
    content: bytes,
) -> None:
    """Walk source order while keeping nested scopes outside the current flow."""

    pending = [expression]
    while pending:
        node = pending.pop()
        if (
            node.type
            in {
                "function_definition",
                "class_definition",
                "lambda",
            }
            and node != expression
        ):
            continue
        if node.type in {"identifier", "keyword_identifier"}:
            if python_identifier_is_read(node):
                append_python_variable_use(state, node, cfg_node_id, content)
            continue
        pending.extend(reversed(node.named_children))
