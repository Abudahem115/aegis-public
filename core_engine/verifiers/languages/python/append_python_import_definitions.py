"""Extract local definitions created by one Python import statement."""

from tree_sitter import Node

from ....parsers.languages.python.node_text import node_text
from ...data_flow import DefinitionKind
from .append_python_variable_definition import append_python_variable_definition
from .python_data_flow_builder_state import PythonDataFlowBuilderState


def append_python_import_definitions(
    state: PythonDataFlowBuilderState,
    statement: Node,
    import_names: frozenset[str],
    cfg_node_id: str,
    content: bytes,
) -> None:
    """Match only parser-normalized local import names inside this statement."""

    module_name = statement.child_by_field_name("module_name")
    candidates: list[Node] = []
    for item in statement.named_children:
        if item == module_name:
            continue
        if item.type == "aliased_import":
            candidate = item.child_by_field_name("alias")
        elif item.type == "dotted_name":
            candidate = item.named_children[0] if item.named_children else None
        else:
            candidate = item if item.type == "identifier" else None
        if candidate is not None and node_text(candidate, content) in import_names:
            candidates.append(candidate)
    for candidate in candidates:
        append_python_variable_definition(
            state,
            candidate,
            DefinitionKind.IMPORT,
            cfg_node_id,
            content,
        )
