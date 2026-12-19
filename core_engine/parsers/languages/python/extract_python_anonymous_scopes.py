"""Extract stable lambda and comprehension scopes from the Python CST."""

from tree_sitter import Node

from ...ir import AnonymousScope, AnonymousScopeKind
from .anonymous_scope_source_order_key import anonymous_scope_source_order_key
from .constants import ANONYMOUS_SCOPE_NODE_TYPES
from .make_anonymous_scope_id import make_anonymous_scope_id
from .scope_ownership_for_node import scope_ownership_for_node
from .source_span_from_node import source_span_from_node


def extract_python_anonymous_scopes(
    root: Node,
    content: bytes,
) -> tuple[AnonymousScope, ...]:
    """Return all anonymous execution scopes in deterministic source order."""

    scopes: list[AnonymousScope] = []
    pending = [root]
    while pending:
        node = pending.pop()
        pending.extend(reversed(node.named_children))
        if node.type not in ANONYMOUS_SCOPE_NODE_TYPES:
            continue
        scope_id = make_anonymous_scope_id(node.type, node.start_byte)
        kind = (
            AnonymousScopeKind.FUNCTION
            if node.type == "lambda"
            else (
                AnonymousScopeKind.TYPE_ALIAS
                if node.type == "type_alias_statement"
                else AnonymousScopeKind.COMPREHENSION
            )
        )
        span = source_span_from_node(node)
        # Parent traversal is deliberately last; all later values are detached
        # from the native Tree-sitter Node before its cursor is walked upward.
        parent_scope = scope_ownership_for_node(node, content)
        scopes.append(
            AnonymousScope(
                scope_id=scope_id,
                kind=kind,
                parent_scope=parent_scope,
                span=span,
            )
        )
    scopes.sort(key=anonymous_scope_source_order_key)
    return tuple(scopes)
