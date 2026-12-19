"""Decide whether an `except ... as name` binding is observable only inside its clause.

Python binds the alias when the handler matches and deletes it when the clause
ends, even if the name was bound before the `try`. Modeling the binding without
modeling that deletion is exact only when nothing outside the clause can see the
name: then the deletion has no reader, and the binding reaches exactly the reads
inside the handler.

So the shape is accepted only when the alias is a plain identifier and the name
occurs nowhere else in the enclosing function -- not read, not bound, not
declared `global` or `nonlocal`, and not mentioned by a nested scope that could
close over it. Anything else keeps the refusal it had before, because a read
after the clause would otherwise see a definition Python has already deleted,
which is how an uninitialized read would go unreported.
"""

from tree_sitter import Node


def python_except_alias_is_contained(clause: Node) -> bool:
    """Return True when the clause's alias name never occurs outside the clause."""

    value = clause.child_by_field_name("value")
    if value is None or value.type != "as_pattern":
        return False
    target = value.child_by_field_name("alias")
    if target is None or target.type != "as_pattern_target":
        return False
    if len(target.named_children) != 1 or target.named_children[0].type != "identifier":
        return False
    name = target.named_children[0].text
    if name is None:
        return False
    scope = clause.parent
    while scope is not None and scope.type not in {"function_definition", "module"}:
        scope = scope.parent
    if scope is None:
        return False
    pending: list[Node] = list(scope.children)
    while pending:
        node = pending.pop()
        if node.id == clause.id:
            continue
        if node.type in {"identifier", "keyword_identifier"} and node.text == name:
            return False
        pending.extend(node.children)
    return True
