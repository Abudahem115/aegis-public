"""Normalize one Python `from ... import ...` statement."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from ...ir import ImportReference
from .node_text import node_text
from .read_import_name import read_import_name
from .scope_ownership_for_node import scope_ownership_for_node
from .source_span_from_node import source_span_from_node


def normalize_import_from_statement(
    statement: Node,
    content: bytes,
) -> tuple[ImportReference, ...]:
    """Return one reference per imported name or wildcard."""

    module_node = statement.child_by_field_name("module_name")
    if module_node is None:
        raise ParserExecutionError(
            "Python grammar omitted the required from-import module.",
            f"Statement starts at byte {statement.start_byte}.",
        )
    module_path = node_text(module_node, content)

    name_nodes = statement.children_by_field_name("name")
    if name_nodes:
        normalized_names = tuple(
            (
                read_import_name(name_node, content),
                source_span_from_node(name_node),
            )
            for name_node in name_nodes
        )
        scope = scope_ownership_for_node(statement, content)
        references: list[ImportReference] = []
        for (imported_name, alias), span in normalized_names:
            references.append(
                ImportReference(
                    module_path=module_path,
                    imported_name=imported_name,
                    local_name=alias or imported_name.partition(".")[0],
                    scope=scope,
                    span=span,
                )
            )
        return tuple(references)

    for child in statement.named_children:
        if child.type == "wildcard_import":
            span = source_span_from_node(child)
            scope = scope_ownership_for_node(statement, content)
            return (
                ImportReference(
                    module_path=module_path,
                    imported_name="*",
                    local_name=None,
                    scope=scope,
                    span=span,
                ),
            )

    raise ParserExecutionError(
        "Python grammar omitted required from-import bindings.",
        f"Statement starts at byte {statement.start_byte}.",
    )
