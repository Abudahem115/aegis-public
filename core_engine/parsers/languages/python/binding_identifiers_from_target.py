"""Read local identifier bindings from one Python assignment target."""

from tree_sitter import Node

BINDING_TARGET_CONTAINER_NODE_TYPES = frozenset(
    {
        "as_pattern_target",
        "dictionary_splat_pattern",
        "expression_list",
        "list",
        "list_pattern",
        "list_splat_pattern",
        "pattern_list",
        "tuple_pattern",
        "tuple",
    }
)


def binding_identifiers_from_target(target: Node) -> tuple[Node, ...]:
    """Return identifiers while excluding attribute and subscript mutations."""

    identifiers: list[Node] = []
    pending = [target]
    while pending:
        node = pending.pop()
        if node.type in {"identifier", "keyword_identifier"}:
            identifiers.append(node)
            continue
        if node.type not in BINDING_TARGET_CONTAINER_NODE_TYPES:
            continue
        pending.extend(reversed(node.named_children))
    return tuple(identifiers)
