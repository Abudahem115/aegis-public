"""Execute the minimal Python name-binding query."""

from tree_sitter import Language, Node, Query, QueryCursor, QueryError

from ....exceptions import ParserExecutionError
from ...ir import SymbolBinding, SymbolBindingKind
from .binding_identifiers_from_target import binding_identifiers_from_target
from .binding_query import PYTHON_BINDING_QUERY
from .lambda_parameter_scope_ownership import lambda_parameter_scope_ownership
from .leftmost_identifier import leftmost_identifier
from .match_pattern_binding_identifiers import match_pattern_binding_identifiers
from .named_expression_scope_ownership import named_expression_scope_ownership
from .node_text import node_text
from .parameter_binding_identifiers import parameter_binding_identifiers
from .parameter_scope_ownership import parameter_scope_ownership
from .scope_ownership_for_node import scope_ownership_for_node
from .source_span_from_node import source_span_from_node
from .symbol_binding_source_order_key import symbol_binding_source_order_key
from .type_parameter_scope_ownership import type_parameter_scope_ownership


def extract_python_bindings(
    root: Node,
    content: bytes,
    language: Language,
) -> tuple[SymbolBinding, ...]:
    """Return lexical binding and dynamic-namespace facts in source order."""

    try:
        query = Query(language, PYTHON_BINDING_QUERY)
    except QueryError as error:
        raise ParserExecutionError(
            "Python binding query is incompatible with the pinned grammar.",
            str(error),
        ) from error

    bindings: list[SymbolBinding] = []
    seen: set[tuple[str, int, int, str, str | None, str | None]] = set()
    for _, captures in QueryCursor(query).matches(root):
        captured_groups = (
            (
                SymbolBindingKind.PARAMETER,
                captures.get("binding.parameter", ()),
                "parameter",
            ),
            (
                SymbolBindingKind.PARAMETER,
                captures.get("binding.lambda_parameter", ()),
                "lambda_parameter",
            ),
            (SymbolBindingKind.WRITE, captures.get("binding.write", ()), "write"),
            (SymbolBindingKind.WRITE, captures.get("binding.match", ()), "match"),
            (
                SymbolBindingKind.WRITE,
                captures.get("binding.type_alias", ()),
                "type_alias",
            ),
            (
                SymbolBindingKind.TYPE_PARAMETER,
                captures.get("binding.type_parameter", ()),
                "type_parameter",
            ),
            (
                SymbolBindingKind.GLOBAL_DIRECTIVE,
                captures.get("binding.global", ()),
                "identifier",
            ),
            (
                SymbolBindingKind.NONLOCAL_DIRECTIVE,
                captures.get("binding.nonlocal", ()),
                "identifier",
            ),
            (
                SymbolBindingKind.DYNAMIC_NAMESPACE,
                captures.get("binding.dynamic_call", ()),
                "dynamic_call",
            ),
            (
                SymbolBindingKind.DYNAMIC_NAMESPACE,
                captures.get("binding.dynamic_alias", ()),
                "dynamic_alias",
            ),
            (
                SymbolBindingKind.DYNAMIC_NAMESPACE,
                captures.get("binding.dynamic_alias_attribute", ()),
                "dynamic_alias_attribute",
            ),
            (
                SymbolBindingKind.DYNAMIC_NAMESPACE,
                captures.get("binding.dynamic_statement", ()),
                "dynamic_statement",
            ),
        )
        for kind, captured_nodes, mode in captured_groups:
            for captured_node in captured_nodes:
                captured_text = node_text(captured_node, content)
                if mode == "dynamic_call" and captured_text not in {
                    "eval",
                    "exec",
                    "globals",
                    "locals",
                    "vars",
                }:
                    continue
                if mode == "dynamic_alias" and captured_text not in {
                    "eval",
                    "exec",
                    "globals",
                    "locals",
                    "vars",
                }:
                    continue
                if mode == "dynamic_alias_attribute" and captured_text not in {
                    "builtins.eval",
                    "builtins.exec",
                    "builtins.globals",
                    "builtins.locals",
                    "builtins.vars",
                }:
                    continue
                if mode in {
                    "dynamic_alias",
                    "dynamic_alias_attribute",
                    "dynamic_call",
                    "dynamic_statement",
                }:
                    identifiers = (captured_node,)
                elif mode in {"type_alias", "type_parameter"}:
                    identifier = leftmost_identifier(captured_node)
                    identifiers = (identifier,) if identifier is not None else ()
                elif mode in {"parameter", "lambda_parameter"}:
                    identifiers = parameter_binding_identifiers(captured_node)
                elif mode == "match":
                    identifiers = match_pattern_binding_identifiers(captured_node)
                else:
                    identifiers = binding_identifiers_from_target(captured_node)
                for identifier in identifiers:
                    span = source_span_from_node(identifier)
                    binding_name = (
                        "*"
                        if kind is SymbolBindingKind.DYNAMIC_NAMESPACE
                        else node_text(identifier, content)
                    )
                    is_named_expression_write = (
                        mode == "write"
                        and identifier.parent is not None
                        and identifier.parent.type == "named_expression"
                    )
                    if mode == "lambda_parameter":
                        scope = lambda_parameter_scope_ownership(captured_node)
                    elif mode == "parameter":
                        scope = parameter_scope_ownership(captured_node, content)
                    elif mode == "type_parameter":
                        scope = type_parameter_scope_ownership(captured_node, content)
                    elif mode == "type_alias":
                        type_alias_statement = captured_node.parent
                        while (
                            type_alias_statement is not None
                            and type_alias_statement.type != "type_alias_statement"
                        ):
                            type_alias_statement = type_alias_statement.parent
                        if type_alias_statement is None:
                            raise ParserExecutionError(
                                "Python type alias has no owning statement.",
                                f"Alias starts at byte {captured_node.start_byte}.",
                            )
                        scope = scope_ownership_for_node(
                            type_alias_statement,
                            content,
                        )
                    elif is_named_expression_write:
                        scope = named_expression_scope_ownership(identifier, content)
                    else:
                        scope = scope_ownership_for_node(identifier, content)
                    key = (
                        kind.value,
                        span.start_byte,
                        span.end_byte,
                        scope.kind.value,
                        scope.definition_id,
                        scope.scope_id,
                    )
                    if key in seen:
                        continue
                    seen.add(key)
                    bindings.append(
                        SymbolBinding(
                            name=binding_name,
                            kind=kind,
                            scope=scope,
                            span=span,
                        )
                    )
    bindings.sort(key=symbol_binding_source_order_key)
    return tuple(bindings)
