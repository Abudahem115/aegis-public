"""Record the weak definition a subscript store makes on its container."""

from tree_sitter import Node

from ....parsers.languages.python.python_container_store_base_identifiers import (
    python_container_store_base_identifiers,
)
from ...data_flow import DefinitionKind
from .append_python_variable_definition import append_python_variable_definition
from .python_data_flow_builder_state import PythonDataFlowBuilderState


def append_python_container_store_definitions(
    state: PythonDataFlowBuilderState,
    target: Node,
    cfg_node_id: str,
    content: bytes,
) -> None:
    """Copy the base name of every subscript written by one assignment target."""

    for identifier in python_container_store_base_identifiers(target):
        append_python_variable_definition(
            state,
            identifier,
            DefinitionKind.CONTAINER_MUTATION,
            cfg_node_id,
            content,
        )
