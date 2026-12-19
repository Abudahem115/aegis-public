"""Execute the named Python definition query and normalize its matches."""

from tree_sitter import Language, Node, Query, QueryCursor, QueryError

from ....exceptions import ParserExecutionError
from ...ir import Definition
from .definition_qualified_name import definition_qualified_name
from .definition_query import PYTHON_DEFINITION_QUERY
from .definition_source_order_key import definition_source_order_key
from .make_definition_id import make_definition_id
from .node_text import node_text
from .parent_definition_id import parent_definition_id
from .source_span_from_node import source_span_from_node
from .symbol_kind_from_definition_node import symbol_kind_from_definition_node


def extract_python_definitions(
    root: Node,
    content: bytes,
    language: Language,
) -> tuple[Definition, ...]:
    """Return every named Python function and class in source order."""

    try:
        query = Query(language, PYTHON_DEFINITION_QUERY)
    except QueryError as error:
        raise ParserExecutionError(
            "Python definition query is incompatible with the pinned grammar.",
            str(error),
        ) from error

    definitions: list[Definition] = []
    for _, captures in QueryCursor(query).matches(root):
        definition_nodes = captures.get("definition.node", ())
        name_nodes = captures.get("definition.name", ())
        if len(definition_nodes) != 1 or len(name_nodes) != 1:
            raise ParserExecutionError(
                "Python definition query returned an invalid capture set.",
                (
                    f"Definition nodes: {len(definition_nodes)}; "
                    f"name nodes: {len(name_nodes)}."
                ),
            )

        definition_node = definition_nodes[0]
        name_node = name_nodes[0]
        name = node_text(name_node, content)
        kind = symbol_kind_from_definition_node(definition_node)
        definition_id = make_definition_id(
            name,
            kind,
            definition_node.start_byte,
        )
        span = source_span_from_node(definition_node)
        name_span = source_span_from_node(name_node)
        qualified_name = definition_qualified_name(definition_node, content)
        parent_id = parent_definition_id(definition_node, content)
        definitions.append(
            Definition(
                definition_id=definition_id,
                name=name,
                qualified_name=qualified_name,
                kind=kind,
                parent_definition_id=parent_id,
                span=span,
                name_span=name_span,
            )
        )

    definitions.sort(key=definition_source_order_key)
    return tuple(definitions)
