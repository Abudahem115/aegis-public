"""Read capture bindings from one Python structural-match pattern."""

from tree_sitter import Node

from .binding_identifiers_from_target import binding_identifiers_from_target

MATCH_PATTERN_CONTAINER_NODE_TYPES = frozenset(
    {
        "case_pattern",
        "dict_pattern",
        "list_pattern",
        "tuple_pattern",
        "union_pattern",
    }
)


def match_pattern_binding_identifiers(pattern: Node) -> tuple[Node, ...]:
    """Return captures while excluding value, class, key, and keyword names."""

    identifiers: list[Node] = []
    pending = [pattern]
    while pending:
        node = pending.pop()
        if node.type in MATCH_PATTERN_CONTAINER_NODE_TYPES:
            pending.extend(reversed(node.named_children))
            continue
        if node.type == "dotted_name":
            name_parts = tuple(
                child for child in node.named_children if child.type == "identifier"
            )
            if len(name_parts) == 1:
                identifiers.append(name_parts[0])
            continue
        if node.type == "splat_pattern":
            identifiers.extend(
                child
                for child in node.named_children
                if child.type in {"identifier", "keyword_identifier"}
            )
            continue
        if node.type == "as_pattern":
            alias = node.child_by_field_name("alias")
            if alias is not None:
                identifiers.extend(binding_identifiers_from_target(alias))
            pending.extend(
                reversed(
                    tuple(child for child in node.named_children if child != alias)
                )
            )
            continue
        if node.type == "class_pattern":
            children = node.named_children
            pending.extend(reversed(children[1:]))
            continue
        if node.type == "keyword_pattern":
            children = node.named_children
            pending.extend(reversed(children[1:]))
            continue
        if node.type == "pair":
            value = node.child_by_field_name("value")
            if value is not None:
                pending.append(value)
    return tuple(identifiers)
