"""Append one bounded copied Python local definition."""

from tree_sitter import Node

from ....exceptions import VerifierResourceLimitError
from ....parsers.languages.python.node_text import node_text
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...data_flow import DefinitionKind, VariableDefinition
from ...data_flow.limits import MAX_DEFINITIONS_PER_FUNCTION
from .make_python_variable_definition_id import make_python_variable_definition_id
from .python_data_flow_builder_state import PythonDataFlowBuilderState


def append_python_variable_definition(
    state: PythonDataFlowBuilderState,
    node: Node,
    kind: DefinitionKind,
    cfg_node_id: str,
    content: bytes,
) -> None:
    """Copy a local identifier definition into bounded data-flow state."""

    name = node_text(node, content)
    if name not in state.local_names:
        return
    if len(state.definitions) >= MAX_DEFINITIONS_PER_FUNCTION:
        raise VerifierResourceLimitError(
            "Python data-flow definition budget exceeded.",
            (
                f"Limit: {MAX_DEFINITIONS_PER_FUNCTION}; "
                f"definition: {state.function_definition_id}."
            ),
        )
    span = source_span_from_node(node)
    state.definitions.append(
        VariableDefinition(
            definition_id=make_python_variable_definition_id(
                state,
                name,
                kind,
                span,
            ),
            name=name,
            kind=kind,
            cfg_node_id=cfg_node_id,
            span=span,
        )
    )
