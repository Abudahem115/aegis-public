"""Find a deliberately tiny set of local statements with no ordinary raise."""

from tree_sitter import Node


def python_nonraising_statement_spans(body: Node | None) -> frozenset[tuple[int, int]]:
    """Exclude pass and simple literal-to-name stores from exception edges.

    This does not assume calls, operators, annotations, unpacking, attributes,
    or interpolated strings succeed. Resource exhaustion/asynchronous errors
    are outside this ordinary language-exception model.
    """
    spans: set[tuple[int, int]] = set()
    if body is None:
        return frozenset()
    pending = [body]
    while pending:
        node = pending.pop()
        if node.type in {"function_definition", "class_definition", "lambda"}:
            continue
        pending.extend(node.named_children)
        if node.type == "pass_statement":
            spans.add((node.start_byte, node.end_byte))
        if node.type != "expression_statement" or len(node.named_children) != 1:
            continue
        assignment = node.named_children[0]
        if assignment.type != "assignment" or assignment.child_by_field_name("type") is not None:
            continue
        left = assignment.child_by_field_name("left")
        right = assignment.child_by_field_name("right")
        if left is not None and left.type == "identifier" and right is not None and right.type in {
            "integer", "float", "true", "false", "none",
        }:
            spans.add((node.start_byte, node.end_byte))
    return frozenset(spans)
