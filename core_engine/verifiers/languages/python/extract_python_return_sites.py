"""Extract ReturnSite facts from a Python function AST node."""

from tree_sitter import Node

from ....parsers import SourceSpan
from ....parsers.languages.python.source_span_from_node import (
    source_span_from_node,
)
from ...interprocedural_return import ReturnSite, return_site_id


def extract_python_return_sites(
    function_node: Node,
    module_id: str,
    definition_id: str,
    source_sha256: str,
) -> tuple[ReturnSite, ...]:
    """Extract explicit ReturnSite facts while detecting try/finally and generators."""

    nested_scope_types = {
        "function_definition",
        "class_definition",
        "lambda",
    }
    is_generator = False
    return_nodes: list[Node] = []

    pending = list(reversed(function_node.named_children))
    while pending:
        curr = pending.pop()
        if curr.type in nested_scope_types:
            continue
        if curr.type in {"yield", "yield_from"}:
            is_generator = True
        elif curr.type == "return_statement":
            return_nodes.append(curr)
        pending.extend(reversed(curr.named_children))

    sites: list[ReturnSite] = []
    for ret_node in return_nodes:
        ret_span = source_span_from_node(ret_node)
        expr_span = None
        if len(ret_node.named_children) > 0:
            first_child = ret_node.named_children[0]
            last_child = ret_node.named_children[-1]
            first_span = source_span_from_node(first_child)
            last_span = source_span_from_node(last_child)
            expr_span = SourceSpan(
                start_byte=first_span.start_byte,
                end_byte=last_span.end_byte,
                start_line=first_span.start_line,
                start_column=first_span.start_column,
                end_line=last_span.end_line,
                end_column=last_span.end_column,
            )

        is_try_finally = False
        curr_parent = ret_node.parent
        while curr_parent is not None and curr_parent != function_node:
            if curr_parent.type == "try_statement":
                is_try_finally = True
                break
            curr_parent = curr_parent.parent

        site = ReturnSite(
            site_id=return_site_id(
                module_id,
                definition_id,
                source_sha256,
                ret_span,
            ),
            module_id=module_id,
            definition_id=definition_id,
            source_sha256=source_sha256,
            return_span=ret_span,
            expression_span=expr_span,
            is_try_finally_enclosed=is_try_finally,
            is_generator=is_generator,
        )
        sites.append(site)

    return tuple(sites)
