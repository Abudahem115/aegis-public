"""Is this definition inside a branch a constant condition rules out?

The command grammar refuses a name two branches disagree about, because
reporting the tainted arm asserts that arm can run. When the condition is made
of constants that assertion is checkable, and this checks it.

    mode = "on"
    if mode == "on":
        bar = param          # the only definition that reaches
    else:
        bar = "safe"         # excluded: the condition is True

The CFG would be the natural home and is not available for it: its contract
requires every condition node to expose both a true and a false transfer, so a
branch cannot be left unreachable there without a schema-level notion of an
infeasible edge. This asks the same question of the syntax instead, one
definition at a time, and needs nothing new.

Excluding a branch cuts both ways, which is the point. Where the constant
selects the tainted arm it turns a refusal into a detection; where it selects
the safe arm it stops the tainted arm from being read as reachable.

`False` is the answer for anything undecided, so a branch is dropped only when
the condition was actually computed.
"""

from tree_sitter import Node

from ....parsers import SourceSpan
from ...constraints.limits import MAX_CONSTANT_BRANCH_DEPTH
from .python_constant_condition_value import python_constant_condition_value

_NESTED_SCOPE_TYPES = frozenset({"function_definition", "class_definition", "lambda"})


class _BranchWalk:
    """Descend to a span, deciding each `if` that encloses it on the way."""

    def __init__(self, constant_names: dict[str, tuple[int, object]]) -> None:
        self._constant_names = constant_names

    def excludes(self, function_node: Node, span: SourceSpan) -> bool:
        node = function_node
        for _ in range(MAX_CONSTANT_BRANCH_DEPTH):
            child = self.containing_child(node, span)
            if child is None or child.type in _NESTED_SCOPE_TYPES:
                # A nested scope has its own bindings; the table describes this
                # one, so nothing inside it can be decided from here.
                return False
            if child.type in {"if_statement", "elif_clause"} and self.branch_excluded(
                child, span
            ):
                return True
            node = child
        return False

    def branch_excluded(self, node: Node, span: SourceSpan) -> bool:
        condition = node.child_by_field_name("condition")
        consequence = node.child_by_field_name("consequence")
        if condition is None or consequence is None:
            return False
        # `None` means undecided, and `is False` / `is True` below both reject
        # it. There is deliberately no separate guard for it: one that changed
        # nothing would read as protection while doing none.
        verdict = python_constant_condition_value(condition, self._constant_names)
        if self.contains(consequence, span):
            return verdict is False
        for alternative in node.children_by_field_name("alternative"):
            if self.contains(alternative, span):
                # An `elif` carries its own condition and is decided on its own
                # pass down the tree. What this settles is only whether the
                # alternative was reached at all.
                return verdict is True
        return False

    def containing_child(self, node: Node, span: SourceSpan) -> Node | None:
        for child in node.named_children:
            if self.contains(child, span):
                return child
        return None

    def contains(self, node: Node, span: SourceSpan) -> bool:
        return node.start_byte <= span.start_byte and span.end_byte <= node.end_byte


def python_span_excluded_by_constant(
    function_node: Node,
    span: SourceSpan,
    constant_names: dict[str, tuple[int, object]],
) -> bool:
    """Return True when a constant condition rules this span's branch out."""

    if not constant_names:
        return False
    return _BranchWalk(constant_names).excludes(function_node, span)
