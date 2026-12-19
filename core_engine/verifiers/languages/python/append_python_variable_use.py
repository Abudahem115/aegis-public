"""Append one bounded copied Python local use."""

from tree_sitter import Node

from ....exceptions import VerifierResourceLimitError
from ....parsers.languages.python.node_text import node_text
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...data_flow import VariableUse
from ...data_flow.limits import MAX_USES_PER_FUNCTION
from .make_python_variable_use_id import make_python_variable_use_id
from .python_data_flow_builder_state import PythonDataFlowBuilderState


def append_python_variable_use(
    state: PythonDataFlowBuilderState,
    node: Node,
    cfg_node_id: str,
    content: bytes,
) -> None:
    """Copy an identifier read only when it names a local binding."""

    name = node_text(node, content)
    if name not in state.local_names:
        return
    if len(state.uses) >= MAX_USES_PER_FUNCTION:
        raise VerifierResourceLimitError(
            "Python data-flow use budget exceeded.",
            (
                f"Limit: {MAX_USES_PER_FUNCTION}; "
                f"definition: {state.function_definition_id}."
            ),
        )
    span = source_span_from_node(node)
    state.uses.append(
        VariableUse(
            use_id=make_python_variable_use_id(state, name, span),
            name=name,
            cfg_node_id=cfg_node_id,
            span=span,
        )
    )
