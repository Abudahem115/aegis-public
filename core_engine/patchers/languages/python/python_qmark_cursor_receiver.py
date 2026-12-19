"""Prove a cursor comes from a connection whose driver uses `?` placeholders.

The receiver must be bound once to `<conn>.cursor()`, and `<conn>` bound once
to a call of a declared constructor. `?` is the placeholder only for qmark
drivers, so the constructors are listed rather than inferred:
`sqlite3.connect`, and the OWASP BenchmarkPython helper
`helpers.db_sqlite.get_connection`, whose body at the pinned commit is
`return sqlite3.connect(DB_PATH)`.
"""

from tree_sitter import Node

from .python_single_block_binding_value import python_single_block_binding_value

QMARK_CONNECTION_CONSTRUCTORS = frozenset(
    {
        ("sqlite3", "connect"),
        ("helpers", "db_sqlite", "get_connection"),
    }
)


def python_qmark_cursor_receiver(scope: Node, receiver: Node, call: Node) -> bool:
    """Return True only when the receiver provably holds a qmark-driver cursor."""

    cursor_value = python_single_block_binding_value(scope, receiver, call)
    if cursor_value is None or cursor_value.type != "call":
        return False
    cursor_function = cursor_value.child_by_field_name("function")
    cursor_arguments = cursor_value.child_by_field_name("arguments")
    if (
        cursor_function is None
        or cursor_function.type != "attribute"
        or cursor_arguments is None
        or cursor_arguments.named_child_count != 0
    ):
        return False
    method = cursor_function.child_by_field_name("attribute")
    connection = cursor_function.child_by_field_name("object")
    if method is None or method.text != b"cursor" or connection is None or connection.type != "identifier":
        return False
    connection_value = python_single_block_binding_value(scope, connection, cursor_value)
    if connection_value is None or connection_value.type != "call":
        return False
    current = connection_value.child_by_field_name("function")
    parts: list[str] = []
    while current is not None and current.type == "attribute":
        attribute = current.child_by_field_name("attribute")
        if attribute is None or attribute.text is None:
            return False
        parts.append(attribute.text.decode("utf-8"))
        current = current.child_by_field_name("object")
    if current is None or current.type != "identifier" or current.text is None:
        return False
    parts.append(current.text.decode("utf-8"))
    return tuple(reversed(parts)) in QMARK_CONNECTION_CONSTRUCTORS
