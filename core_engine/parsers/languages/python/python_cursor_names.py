"""Names in a function that hold a database cursor.

A call target is resolved statically here, the same way `import os` followed by
`os.system(...)` is resolved to `('os', 'system')`. A SQL execution needs the
same treatment for a different reason: it is `cur.execute(sql)`, and `cur` is
whatever the author called the local variable, so the path recorded for it
would be program-specific and no taint policy could name it.

What *is* fixed is the shape PEP 249 gives every driver: a cursor comes from
calling `.cursor()` on a connection. So a name is treated as a cursor when the
function binds it **once**, from a call whose method is `cursor`, and never
rebinds it:

    con = helpers.db_sqlite.get_connection()
    cur = con.cursor()
    cur.execute(sql)          # `cur` is a cursor

Nothing here needs to know what `con` is, which matters because in the OWASP
corpus it comes from a helper in another file. The `.cursor()` call is the
evidence, and it is local.

A name bound more than once, bound by anything else, or never bound in this
function is not a cursor as far as this is concerned. That refusal costs
detections on drivers that hand out a cursor some other way; inventing one
would cost the difference between reporting a SQL sink and reporting any
method anywhere that happens to be called `execute`.
"""

from tree_sitter import Node

_NESTED_SCOPE_TYPES = frozenset({"function_definition", "class_definition", "lambda"})


class _CursorBindings:
    """Count how a function binds each name, and which came from `.cursor()`."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}
        self.from_cursor_call: set[str] = set()

    def visit(self, node: Node) -> None:
        if node.type == "assignment":
            self._visit_assignment(node)
            return
        if node.type in {"augmented_assignment", "named_expression"}:
            target = node.child_by_field_name("left") or node.child_by_field_name(
                "name"
            )
            if target is not None:
                self.bind(target)
            return
        if node.type in {
            "for_statement",
            "for_in_clause",
            "as_pattern",
            "except_clause",
            "with_item",
            "import_statement",
            "import_from_statement",
            "global_statement",
            "nonlocal_statement",
        }:
            self.bind(node)

    def _visit_assignment(self, node: Node) -> None:
        target = node.child_by_field_name("left")
        value = node.child_by_field_name("right")
        if target is None:
            return
        self.bind(target)
        if target.type != "identifier" or target.text is None or value is None:
            return
        if self._is_cursor_call(value):
            self.from_cursor_call.add(target.text.decode("utf-8", "replace"))

    def _is_cursor_call(self, value: Node) -> bool:
        if value.type != "call":
            return False
        function = value.child_by_field_name("function")
        if function is None or function.type != "attribute":
            return False
        method = function.child_by_field_name("attribute")
        return method is not None and method.text == b"cursor"

    def bind(self, node: Node) -> None:
        pending = [node]
        while pending:
            current = pending.pop()
            if current.type == "identifier" and current.text is not None:
                name = current.text.decode("utf-8", "replace")
                self.counts[name] = self.counts.get(name, 0) + 1
            pending.extend(current.named_children)


def python_cursor_names(function_node: Node) -> frozenset[str]:
    """Return the names this function binds exactly once from `.cursor()`."""

    body = function_node.child_by_field_name("body")
    if body is None:
        return frozenset()
    bindings = _CursorBindings()
    parameters = function_node.child_by_field_name("parameters")
    if parameters is not None:
        bindings.bind(parameters)
    pending = list(body.named_children)
    while pending:
        node = pending.pop()
        if node.type in _NESTED_SCOPE_TYPES:
            continue
        bindings.visit(node)
        pending.extend(node.named_children)
    return frozenset(
        name
        for name in bindings.from_cursor_call
        if bindings.counts.get(name, 0) == 1
    )
