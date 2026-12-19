"""Find the names a subscript assignment target writes into.

`binding_identifiers_from_target` deliberately excludes subscript and attribute
mutation, because `d['k'] = v` does not bind the name `d` -- it mutates the
object `d` already refers to. That exclusion is correct about binding and it
makes the write invisible, so a value stored into a container disappears from
the analysis.

This returns the base name instead: the `d` in `d['k']`, `d['a']['b']` and
`d[i][j]`. Nothing here claims which element was written. A caller that treats
the whole container as carrying whatever was stored into any of its elements
is over-approximating on purpose, which is the direction a fail-closed
analysis has to err in.

Attribute targets (`obj.field = v`) are not returned. Object fields are a
different question from container elements and are not modeled.
"""

from tree_sitter import Node

from .binding_identifiers_from_target import BINDING_TARGET_CONTAINER_NODE_TYPES


def python_container_store_base_identifiers(target: Node) -> tuple[Node, ...]:
    """Return the base identifier of every subscript written by one target."""

    identifiers: list[Node] = []
    pending = [target]
    while pending:
        node = pending.pop()
        if node.type == "subscript":
            base = node.child_by_field_name("value")
            while base is not None and base.type == "subscript":
                base = base.child_by_field_name("value")
            if base is not None and base.type in {"identifier", "keyword_identifier"}:
                identifiers.append(base)
            continue
        if node.type not in BINDING_TARGET_CONTAINER_NODE_TYPES:
            continue
        pending.extend(reversed(node.named_children))
    return tuple(identifiers)
