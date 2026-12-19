"""Normalize one Python `import ...` statement."""

from tree_sitter import Node

from ....exceptions import ParserExecutionError
from ...ir import ImportReference
from .read_import_name import read_import_name
from .scope_ownership_for_node import scope_ownership_for_node
from .source_span_from_node import source_span_from_node


def normalize_import_statement(
    statement: Node,
    content: bytes,
) -> tuple[ImportReference, ...]:
    """Return one reference per directly imported module."""

    name_nodes = statement.children_by_field_name("name")
    if not name_nodes:
        raise ParserExecutionError(
            "Python grammar omitted required import names.",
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
    for (module_path, alias), span in normalized_names:
        references.append(
            ImportReference(
                module_path=module_path,
                imported_name=None,
                local_name=alias or module_path.partition(".")[0],
                scope=scope,
                span=span,
            )
        )
    return tuple(references)
