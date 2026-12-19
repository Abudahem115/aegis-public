"""Names a function binds exactly once, to a value that is a constant.

`python_constant_expression_value` can decide `'should' not in TestParam` only
if it is told what `TestParam` holds. This builds that table, and the rule it
follows is what makes the answer safe rather than likely: a name is included
only when the whole function binds it **once**.

One binding means the value at any point after it is that value -- no branch
assigned something else, no loop is rebinding it, no handler caught into it. So
every other way Python has of binding a name counts here and disqualifies the
name outright: augmented assignment, a `for` target, a `with ... as`, an
`except ... as`, a walrus, an import alias, a parameter, a `global`/`nonlocal`
declaration, tuple unpacking, and being the base of a subscript or attribute
store.

Values resolve in rounds so that `possible = "ABC"` can be read before
`guess = possible[0]`, stopping when nothing new resolves. Each entry carries
the byte at which its binding ends, because a name read *before* its only
assignment is an `UnboundLocalError`, not that value, and the caller has to be
able to tell the difference.

Nested functions, classes and lambdas are skipped: they bind their own names
and close over these, and neither question is this one.
"""

from tree_sitter import Node

from ...constraints.limits import MAX_CONSTANT_NAME_RESOLUTION_ROUNDS
from .python_constant_expression_value import (
    UNKNOWN,
    python_constant_expression_value,
)

_NESTED_SCOPE_TYPES = frozenset({"function_definition", "class_definition", "lambda"})
_STORE_BASE_TYPES = frozenset({"subscript", "attribute"})


class _BindingCollector:
    """Tally the bindings a function performs, and the constant candidates."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}
        self.candidates: list[tuple[str, int, str]] = []

    def add(self, node: Node, weight: int = 1) -> None:
        for name in self.identifiers(node):
            self.counts[name] = self.counts.get(name, 0) + weight

    def count(self, node: Node) -> None:
        if node.type in {"global_statement", "nonlocal_statement"}:
            # Weight two, so the name can never qualify: the binding this
            # declaration points at is outside the function and invisible here.
            self.add(node, weight=2)
            return
        if node.type in {"assignment", "augmented_assignment", "named_expression"}:
            self._count_assignment(node)
            return
        if node.type in {"for_statement", "for_in_clause"}:
            target = node.child_by_field_name("left")
            if target is not None:
                self.add(target)
            return
        if node.type in {
            "as_pattern",
            "except_clause",
            "with_item",
            "import_statement",
            "import_from_statement",
        }:
            self.add(node)

    def _count_assignment(self, node: Node) -> None:
        target = node.child_by_field_name("left") or node.child_by_field_name("name")
        value = node.child_by_field_name("right") or node.child_by_field_name("value")
        if target is None:
            return
        if target.type in _STORE_BASE_TYPES:
            base = target.child_by_field_name("value") or (
                target.named_children[0] if target.named_children else None
            )
            if base is not None:
                self.add(base)
            return
        names = self.identifiers(target)
        self.add(target)
        if (
            node.type == "assignment"
            and target.type == "identifier"
            and value is not None
            and value.text is not None
            and len(names) == 1
        ):
            self.candidates.append(
                (names[0], node.end_byte, value.text.decode("utf-8", "replace"))
            )

    def identifiers(self, node: Node) -> list[str]:
        found: list[str] = []
        pending = [node]
        while pending:
            current = pending.pop()
            if current.type == "identifier" and current.text is not None:
                found.append(current.text.decode("utf-8", "replace"))
            pending.extend(reversed(current.named_children))
        return found


def python_function_constant_names(
    function_node: Node,
) -> dict[str, tuple[int, object]]:
    """Return name -> (binding end byte, constant value) for this function."""

    body = function_node.child_by_field_name("body")
    if body is None:
        return {}
    collector = _BindingCollector()
    parameters = function_node.child_by_field_name("parameters")
    if parameters is not None:
        collector.add(parameters)
    pending = list(reversed(body.named_children))
    while pending:
        node = pending.pop()
        if node.type in _NESTED_SCOPE_TYPES:
            continue
        collector.count(node)
        pending.extend(reversed(node.named_children))
    resolved: dict[str, tuple[int, object]] = {}
    for _ in range(MAX_CONSTANT_NAME_RESOLUTION_ROUNDS):
        progressed = False
        for name, end_byte, expression in collector.candidates:
            if name in resolved or collector.counts.get(name, 0) != 1:
                continue
            value = python_constant_expression_value(
                expression,
                {
                    known: known_value
                    for known, (known_end, known_value) in resolved.items()
                    if known_end <= end_byte
                },
            )
            if value is not UNKNOWN:
                resolved[name] = (end_byte, value)
                progressed = True
        if not progressed:
            break
    return resolved
