"""Resolve a write into imported module state to one path for every program.

Every sink this engine could name until now was a call, because a call has a
target path a policy can declare. `mysession[cookie] = value` has no call in
it, and the name is whatever the author imported -- so a policy could neither
name it nor recognise it.

This resolves it the way `<db-cursor>` resolved `cur.execute`. A subscript
store whose base is a bare name bound by an import becomes the canonical path
`('<module-state>', 'setitem')`, recorded as a call whose argument zero is the
stored value, and every consumer of the parser IR sees the one path.

The head is deliberately about what the parser proved and not about what it
means: this says a value was written into state shared with every importer of
that module. Whether that makes it a session token is the rule's claim, not
this one's.

The shape is narrow on purpose. `NAME[key] = value` only: a local dict is not
this, and an augmented store is not this. Each is a different question and
answering them here would be guessing at both.

An attribute base such as `os.environ[k]` is not this either, and it is worth
saying that no separate check enforces it. The base's text is `os.environ`,
which no import binds -- `import os` binds `os` -- so the membership test
below already rejects it. A second check on the node type would have looked
like a guard and been one no test could distinguish from its absence.
"""

from typing import Final

from tree_sitter import Node

PYTHON_MODULE_STATE_HEAD: Final[str] = "<module-state>"
PYTHON_MODULE_STATE_STORE_TARGET: Final[tuple[str, ...]] = (
    PYTHON_MODULE_STATE_HEAD,
    "setitem",
)


def python_module_state_store_target(
    assignment: Node,
    import_bound_names: frozenset[str],
) -> tuple[Node, Node] | None:
    """Return the (subscript target, stored value) nodes, or None."""

    if assignment.type != "assignment":
        return None
    target = assignment.child_by_field_name("left")
    value = assignment.child_by_field_name("right")
    if target is None or value is None or target.type != "subscript":
        return None
    base = target.child_by_field_name("value")
    if (
        base is None
        or base.text is None
        or base.text.decode("utf-8", "replace") not in import_bound_names
    ):
        return None
    return target, value
