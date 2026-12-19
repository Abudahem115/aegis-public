"""Execute the single Python import query and normalize its captures."""

from tree_sitter import Language, Node, Query, QueryCursor, QueryError

from ....exceptions import ParserExecutionError
from ...ir import ImportReference
from .import_query import PYTHON_IMPORT_QUERY
from .node_source_order_key import node_source_order_key
from .normalize_future_import_statement import normalize_future_import_statement
from .normalize_import_from_statement import normalize_import_from_statement
from .normalize_import_statement import normalize_import_statement


def extract_python_imports(
    root: Node,
    content: bytes,
    language: Language,
) -> tuple[ImportReference, ...]:
    """Return every Python import capture in deterministic source order."""

    try:
        query = Query(language, PYTHON_IMPORT_QUERY)
    except QueryError as error:
        raise ParserExecutionError(
            "Python import query is incompatible with the pinned grammar.",
            str(error),
        ) from error

    captures = QueryCursor(query).captures(root)
    statements = list(captures.get("import.statement", ()))
    statements.sort(key=node_source_order_key)

    references: list[ImportReference] = []
    for statement in statements:
        if statement.type == "import_statement":
            references.extend(normalize_import_statement(statement, content))
        elif statement.type == "import_from_statement":
            references.extend(normalize_import_from_statement(statement, content))
        elif statement.type == "future_import_statement":
            references.extend(normalize_future_import_statement(statement, content))
        else:
            raise ParserExecutionError(
                "Python import query captured an unsupported statement.",
                f"Node: {statement.type}; byte: {statement.start_byte}.",
            )
    return tuple(references)
