"""Extract Python function parameters as entry definitions."""

from tree_sitter import Node

from ....exceptions import DataFlowConstructionError
from ....parsers.languages.python.parameter_binding_identifiers import (
    parameter_binding_identifiers,
)
from ...data_flow import DefinitionKind
from .append_python_variable_definition import append_python_variable_definition
from .python_data_flow_builder_state import PythonDataFlowBuilderState


def append_python_parameter_definitions(
    state: PythonDataFlowBuilderState,
    function_node: Node,
    content: bytes,
) -> None:
    """Place every runtime parameter definition at function entry."""

    parameters = function_node.child_by_field_name("parameters")
    if parameters is None:
        raise DataFlowConstructionError(
            "Pinned Python grammar omitted function parameters.",
            f"Byte: {function_node.start_byte}.",
        )
    for parameter in parameters.named_children:
        for identifier in parameter_binding_identifiers(parameter):
            append_python_variable_definition(
                state,
                identifier,
                DefinitionKind.PARAMETER,
                state.entry_node_id,
                content,
            )
