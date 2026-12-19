"""Reconstruct a dictionary built with literal keys, key by key.

The same problem `python_indexed_container_elements` solves for lists, in the
shape the OWASP corpus writes far more often. Read as a blob, a dictionary is
credited with every value written into it and never loses one, so every read of
it is attacker-controlled once any key is:

    store['keyA'] = 'a-Value'
    store['keyB'] = param
    store['keyC'] = 'another-Value'
    bar = store['keyB']     # param
    bar = store['keyA']     # 'a-Value', and this is the one that survives

Read as a blob, `bar` is attacker-controlled at the end. It is a literal, and
the samples the shape comes from are adjudicated safe.

A name qualifies only when the whole picture is visible and fixed:

- assigned exactly once, to an empty dictionary literal
- every other mention is `name[<string literal>] = value` or a read
  `name[<string literal>]`
- every one of those statements is a direct child of the **same** block, so
  they run in the order they are written with nothing branching between them
- every key is stored at most once, so a read has one value and not a history
- every key read has been stored

Anything else disqualifies the name and the caller keeps the blob model, which
stays sound for a dictionary nothing ever overwrites and which the weak-update
guarantee elsewhere depends on.
"""

import ast

from tree_sitter import Node

from .python_keyed_container_trace import PythonKeyedContainerTrace

_NESTED_SCOPE_TYPES = frozenset({"function_definition", "class_definition", "lambda"})


class _KeyedTraceCollector:
    """Classify every mention of every name in one function body."""

    def __init__(self) -> None:
        self.traces: dict[str, PythonKeyedContainerTrace] = {}

    def classify(self, name_node: Node) -> None:
        """Record what one mention of a name does, or disqualify the name."""

        if name_node.text is None:
            return
        name = name_node.text.decode("utf-8", "replace")
        trace = self.traces.setdefault(name, PythonKeyedContainerTrace())
        parent = name_node.parent
        statement = self.enclosing_statement(name_node)
        if parent is None or statement is None:
            trace.disqualified = True
            return
        left = parent.child_by_field_name("left")
        if parent.type == "assignment" and left is not None and left.id == name_node.id:
            value = parent.child_by_field_name("right")
            if value is None or value.type != "dictionary" or value.named_children:
                trace.disqualified = True
                return
            trace.record(statement, "start", None, None)
            return
        base = parent.child_by_field_name("value")
        if parent.type != "subscript" or base is None or base.id != name_node.id:
            trace.disqualified = True
            return
        key = self.string_literal(parent.child_by_field_name("subscript"))
        if key is None:
            trace.disqualified = True
            return
        stored = self.stored_value(parent)
        if stored is not None:
            trace.record(statement, "store", key, stored)
            return
        trace.record(statement, "read", key, None)

    @staticmethod
    def stored_value(subscript: Node) -> Node | None:
        """Return the value assigned into this subscript, or None for a read."""

        parent = subscript.parent
        if (
            parent is None
            or parent.type != "assignment"
            or (parent.child_by_field_name("left") or subscript).id != subscript.id
        ):
            return None
        return parent.child_by_field_name("right")

    @staticmethod
    def enclosing_statement(node: Node) -> Node | None:
        """Return the block-level statement this node belongs to."""

        current: Node | None = node
        while current is not None:
            parent = current.parent
            if parent is not None and parent.type == "block":
                return current
            current = parent
        return None

    @staticmethod
    def string_literal(node: Node | None) -> str | None:
        """Return a plain string literal's value, or None for anything else."""

        if node is None or node.type != "string" or node.text is None:
            return None
        try:
            value = ast.literal_eval(node.text.decode("utf-8"))
        except (MemoryError, RecursionError, SyntaxError, ValueError):
            return None
        return value if isinstance(value, str) else None


def python_keyed_container_values(
    function_node: Node,
) -> dict[str, dict[str, Node]]:
    """Return name -> key -> value node for every dictionary this can read."""

    body = function_node.child_by_field_name("body")
    if body is None:
        return {}
    collector = _KeyedTraceCollector()
    pending = list(body.named_children)
    while pending:
        node = pending.pop()
        if node.type in _NESTED_SCOPE_TYPES:
            continue
        if node.type == "identifier":
            collector.classify(node)
            continue
        pending.extend(node.named_children)
    resolved: dict[str, dict[str, Node]] = {}
    for name, trace in collector.traces.items():
        values = trace.values()
        if values is not None:
            resolved[name] = values
    return resolved
