"""Extract local definitions from one Python binding target."""

from tree_sitter import Node

from ....parsers.languages.python.binding_identifiers_from_target import (
    binding_identifiers_from_target,
)
from ...data_flow import DefinitionKind
from .append_python_variable_definition import append_python_variable_definition
from .python_data_flow_builder_state import PythonDataFlowBuilderState


def append_python_target_definitions(
    state: PythonDataFlowBuilderState,
    target: Node,
    kind: DefinitionKind,
    cfg_node_id: str,
    content: bytes,
) -> None:
    """Copy identifier targets while excluding attribute and subscript mutation."""

    for identifier in binding_identifiers_from_target(target):
        append_python_variable_definition(
            state,
            identifier,
            kind,
            cfg_node_id,
            content,
        )
