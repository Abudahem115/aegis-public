"""Normalize one Python `from __future__ import ...` statement."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from ...ir import ImportReference
from .read_import_name import read_import_name
from .scope_ownership_for_node import scope_ownership_for_node
from .source_span_from_node import source_span_from_node


def normalize_future_import_statement(
    statement: Node,
    content: bytes,
) -> tuple[ImportReference, ...]:
    """Represent future features as explicit `__future__` imports."""

    name_nodes = statement.children_by_field_name("name")
    if not name_nodes:
        raise ParserExecutionError(
            "Python grammar omitted required future-import names.",
            f"Statement starts at byte {statement.start_byte}.",
        )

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
                module_path="__future__",
                imported_name=imported_name,
                local_name=alias or imported_name.partition(".")[0],
                scope=scope,
                span=span,
            )
        )
    return tuple(references)
