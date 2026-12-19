"""Reconstruct a list built by `append` and rearranged by `pop`, element by element.

The container model everywhere else is a blob: a name is credited with every
value written into it and never loses one. That is the safe direction for a
store and the wrong one after a removal, because `pop` shifts every later
element down and the index that used to name a value now names its neighbour:

    lst.append('safe')
    lst.append(param)
    lst.append('moresafe')
    lst.pop(0)
    bar = lst[1]        # 'moresafe', not param

Read as a blob, `bar` is attacker-controlled. It is a literal. This returns the
elements in order so a read can be resolved to the one it actually names.

A name qualifies only when the whole picture is visible and fixed:

- assigned exactly once, to an empty list literal
- every other mention is `name.append(x)` with one positional argument,
  `name.pop()` or `name.pop(<int literal>)`, or `name[<int literal>]`
- every one of those statements is a direct child of the **same** block, so
  they run in the order they are written with nothing branching between them

Anything else disqualifies the name, and the caller keeps the blob model --
which stays sound for a container nothing ever removes from, and which the
argument-vector reader depends on.

This returns the reads alongside the elements rather than judging them, because
two callers want opposite things from the same trace. The taint side resolves a
read to the element it names and has no use for one that names nothing.
CWE-125 wants exactly the ones that name nothing: a constant index outside a
list this reconstructed is a read that raises `IndexError` every time it runs.
"""

import ast
from dataclasses import dataclass

from tree_sitter import Node

_NESTED_SCOPE_TYPES = frozenset({"function_definition", "class_definition", "lambda"})


@dataclass(frozen=True, slots=True)
class PythonContainerTrace:
    """One reconstructed list: its elements, and every constant read of it."""

    elements: tuple[Node, ...]
    reads: tuple[tuple[int, Node], ...]


class _ContainerTrace:
    """One name's mentions, in the order they appear in a single block."""

    def __init__(self) -> None:
        self.block_id: int | None = None
        self.disqualified = False
        # (statement start byte, kind, payload)
        self.events: list[tuple[int, str, Node | int | None]] = []
        self.read_nodes: dict[int, Node] = {}

    def record(self, statement: Node, kind: str, payload: Node | int | None) -> None:
        parent = statement.parent
        if parent is None:
            self.disqualified = True
            return
        if self.block_id is None:
            self.block_id = parent.id
        elif self.block_id != parent.id:
            self.disqualified = True
            return
        self.events.append((statement.start_byte, kind, payload))

    def resolve(self) -> PythonContainerTrace | None:
        if self.disqualified:
            return None
        values: list[Node] = []
        started = False
        reads: list[tuple[int, Node]] = []
        for start, kind, payload in sorted(self.events, key=lambda item: item[0]):
            if kind == "start":
                if started:
                    return None
                started = True
            elif kind == "append":
                if not started or not isinstance(payload, Node):
                    return None
                values.append(payload)
            elif kind == "pop":
                if not started:
                    return None
                index = len(values) - 1 if payload is None else payload
                if not isinstance(index, int) or not 0 <= index < len(values):
                    return None
                values.pop(index)
            elif kind == "read":
                if not isinstance(payload, int):
                    return None
                node = self.read_nodes.get(start)
                if node is None:
                    return None
                reads.append((payload, node))
            else:
                return None
        if not started:
            return None
        return PythonContainerTrace(tuple(values), tuple(reads))


class _TraceCollector:
    """Classify every mention of every name in one function body."""

    def __init__(self) -> None:
        self.traces: dict[str, _ContainerTrace] = {}

    def classify(self, name_node: Node) -> None:
        """Record what one mention of a name does, or disqualify the name."""

        if name_node.text is None:
            return
        name = name_node.text.decode("utf-8", "replace")
        trace = self.traces.setdefault(name, _ContainerTrace())
        parent = name_node.parent
        statement = self._enclosing_statement(name_node)
        if parent is None or statement is None:
            trace.disqualified = True
            return
        left = parent.child_by_field_name("left")
        if parent.type == "assignment" and left is not None and left.id == name_node.id:
            value = parent.child_by_field_name("right")
            if value is None or value.type != "list" or value.named_children:
                trace.disqualified = True
                return
            trace.record(statement, "start", None)
            return
        receiver = parent.child_by_field_name("object")
        if (
            parent.type == "attribute"
            and receiver is not None
            and receiver.id == name_node.id
        ):
            self._classify_method(parent, statement, trace)
            return
        base = parent.child_by_field_name("value")
        if parent.type == "subscript" and base is not None and base.id == name_node.id:
            index = self._integer_literal(parent.child_by_field_name("subscript"))
            if index is None:
                trace.disqualified = True
                return
            trace.read_nodes[statement.start_byte] = parent
            trace.record(statement, "read", index)
            return
        trace.disqualified = True

    def _classify_method(
        self,
        attribute: Node,
        statement: Node,
        trace: _ContainerTrace,
    ) -> None:
        call = attribute.parent
        method = attribute.child_by_field_name("attribute")
        if (
            call is None
            or call.type != "call"
            or method is None
            or method.text is None
            or (call.child_by_field_name("function") or attribute).id != attribute.id
        ):
            trace.disqualified = True
            return
        arguments = call.child_by_field_name("arguments")
        if arguments is None or any(
            child.type in {"keyword_argument", "list_splat", "dictionary_splat"}
            for child in arguments.named_children
        ):
            trace.disqualified = True
            return
        name = method.text.decode("utf-8", "replace")
        if name == "append" and len(arguments.named_children) == 1:
            trace.record(statement, "append", arguments.named_children[0])
            return
        if name == "pop" and not arguments.named_children:
            trace.record(statement, "pop", None)
            return
        if name == "pop" and len(arguments.named_children) == 1:
            index = self._integer_literal(arguments.named_children[0])
            if index is None:
                trace.disqualified = True
                return
            trace.record(statement, "pop", index)
            return
        trace.disqualified = True

    def _enclosing_statement(self, node: Node) -> Node | None:
        current: Node | None = node
        while current is not None:
            parent = current.parent
            if parent is not None and parent.type == "block":
                return current
            current = parent
        return None

    def _integer_literal(self, node: Node | None) -> int | None:
        if node is None or node.type != "integer" or node.text is None:
            return None
        try:
            value = ast.literal_eval(node.text.decode("utf-8"))
        except (MemoryError, RecursionError, SyntaxError, ValueError):
            return None
        return value if isinstance(value, int) and not isinstance(value, bool) else None


def python_container_element_traces(
    function_node: Node,
) -> dict[str, PythonContainerTrace]:
    """Return name -> reconstructed elements and constant reads."""

    body = function_node.child_by_field_name("body")
    if body is None:
        return {}
    collector = _TraceCollector()
    pending = list(body.named_children)
    while pending:
        node = pending.pop()
        if node.type in _NESTED_SCOPE_TYPES:
            continue
        if node.type == "identifier":
            collector.classify(node)
            continue
        pending.extend(node.named_children)
    resolved: dict[str, PythonContainerTrace] = {}
    for name, trace in collector.traces.items():
        value = trace.resolve()
        if value is not None:
            resolved[name] = value
    return resolved
