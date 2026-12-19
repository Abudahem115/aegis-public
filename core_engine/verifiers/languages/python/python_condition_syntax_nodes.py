"""Map copied CFG condition identities back inside one live parse session."""

from tree_sitter import Node

from ...cfg import CFGNode


def python_condition_syntax_nodes(
    function_node: Node,
    condition_nodes: tuple[CFGNode, ...],
) -> dict[str, Node]:
    """Return exact-span syntax nodes while keeping them session-local."""

    wanted = {
        (value.span.start_byte, value.span.end_byte): value.node_id
        for value in condition_nodes
    }
    matches: dict[str, list[Node]] = {value.node_id: [] for value in condition_nodes}
    pending = [function_node]
    while pending:
        node = pending.pop()
        node_id = wanted.get((node.start_byte, node.end_byte))
        if node_id is not None:
            matches[node_id].append(node)
        pending.extend(reversed(node.named_children))
    result: dict[str, Node] = {}
    for node_id in sorted(matches):
        values = matches[node_id]
        exact = tuple(values)
        if len(exact) == 1:
            result[node_id] = exact[0]
    return result
