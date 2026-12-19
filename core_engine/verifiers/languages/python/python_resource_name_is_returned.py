"""Decide whether the function that acquired a resource returns its bound name.

`r = socket.socket(); ...; return r` may be a factory, but this intraprocedural
analysis cannot prove who owns or closes the resource after the return. The
2026-09-15 review asked that this shape be out of scope rather than a finding,
so the slice asks this question before concluding anything.

Only the name itself counts as returned -- `return r`, or `r` as an element of a
returned tuple, list or parenthesised expression. `return r.read()` returns
something the resource produced and leaves the resource behind. A return inside
a nested function or lambda belongs to that inner scope and does not count.
"""

from tree_sitter import Node

from core_engine.exceptions import AEGisBaseException

from ....parsers import SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....validation import FileSnapshot

_CONTAINERS = frozenset(
    {"expression_list", "tuple", "list", "parenthesized_expression"}
)
_INNER_SCOPES = frozenset({"function_definition", "lambda", "class_definition"})


def python_resource_name_is_returned(
    snapshot: FileSnapshot,
    binding_span: SourceSpan,
    name: str,
) -> bool:
    """Return True when the acquiring function returns the bound name itself."""

    try:
        tree = parse_valid_python_tree(
            snapshot.content, snapshot.path, load_python_language()
        )
    except AEGisBaseException:
        return False
    function: Node | None = None
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.start_byte > binding_span.start_byte or node.end_byte < binding_span.end_byte:
            continue
        if node.type == "function_definition":
            function = node
        pending.extend(node.named_children)
    body = None if function is None else function.child_by_field_name("body")
    if body is None:
        return False
    encoded = name.encode("utf-8")
    walk = list(body.named_children)
    while walk:
        node = walk.pop()
        if node.type in _INNER_SCOPES:
            continue
        if node.type == "return_statement":
            values = list(node.named_children)
            while values:
                value = values.pop()
                if value.type == "identifier" and value.text == encoded:
                    return True
                if value.type in _CONTAINERS:
                    values.extend(value.named_children)
            continue
        walk.extend(node.named_children)
    return False
