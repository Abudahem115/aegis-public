"""Extract the first bounded local Python data-flow fact slice."""

from tree_sitter import Node

from ....parsers.languages.python.python_container_mutation_call import (
    python_container_mutation_call,
)
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGNodeKind, FunctionCFG
from ...data_flow import DefinitionKind, UnsupportedDataFlow
from .append_python_container_store_definitions import (
    append_python_container_store_definitions,
)
from .append_python_expression_uses import append_python_expression_uses
from .append_python_import_definitions import append_python_import_definitions
from .append_python_target_definitions import append_python_target_definitions
from .append_python_variable_definition import append_python_variable_definition
from .cfg_node_for_syntax_node import cfg_node_for_syntax_node
from .python_conditional_expression_arms import (
    python_conditional_expression_arms,
)
from .python_data_flow_builder_state import PythonDataFlowBuilderState


def append_python_body_data_flow_facts(
    state: PythonDataFlowBuilderState,
    body: Node,
    graph: FunctionCFG,
    import_names: frozenset[str],
    content: bytes,
) -> None:
    """Copy definitions and reads while making deferred semantics explicit."""

    deferred_subtrees = {
        "class_definition": "nested_class_binding",
        "function_definition": "nested_function_binding",
        "lambda": "lambda_scope",
        "list_comprehension": "comprehension_scope",
        "set_comprehension": "comprehension_scope",
        "type_alias_statement": "type_alias_binding",
        "dictionary_comprehension": "comprehension_scope",
        "generator_expression": "generator_scope",
    }
    pending = list(reversed(body.named_children))
    while pending:
        node = pending.pop()
        deferred_kind = deferred_subtrees.get(node.type)
        if deferred_kind is not None:
            state.unsupported.append(
                UnsupportedDataFlow(
                    deferred_kind,
                    source_span_from_node(node),
                    "Nested or anonymous scope data flow is not modeled.",
                )
            )
            continue
        if node.type == "delete_statement":
            state.unsupported.append(
                UnsupportedDataFlow(
                    "delete_statement",
                    source_span_from_node(node),
                    "Local unbinding and unbound-state propagation are deferred.",
                )
            )
            continue
        if node.type == "as_pattern" and node.parent is not None and node.parent.type == "except_clause":
            # Reached only for a contained alias; the CFG refuses every other
            # one. The handled type is read and the alias bound at the dispatch.
            cfg_node = cfg_node_for_syntax_node(graph, node)
            target = node.child_by_field_name("alias")
            if cfg_node.kind is CFGNodeKind.EXCEPT_DISPATCH and target is not None:
                append_python_variable_definition(
                    state,
                    target.named_children[0],
                    DefinitionKind.EXCEPTION_BINDING,
                    cfg_node.node_id,
                    content,
                )
                pending.extend(
                    reversed([child for child in node.named_children if child.id != target.id])
                )
                continue
        if node.type == "as_pattern" and node.parent is not None and node.parent.type == "with_item":
            # `with open(p) as fd` binds fd to what `open(p)` returned, at the
            # header call -- the same event as `fd = open(p)`, so it is the
            # same definition kind and the taint facts give it the same value.
            cfg_node = cfg_node_for_syntax_node(graph, node)
            target = node.child_by_field_name("alias")
            if cfg_node.kind is CFGNodeKind.CALL and target is not None:
                append_python_variable_definition(
                    state,
                    target.named_children[0],
                    DefinitionKind.ASSIGNMENT,
                    cfg_node.node_id,
                    content,
                )
                pending.extend(
                    reversed([child for child in node.named_children if child.id != target.id])
                )
                continue
        if node.type in {"import_statement", "import_from_statement"}:
            cfg_node = cfg_node_for_syntax_node(graph, node)
            if cfg_node.kind is CFGNodeKind.UNSUPPORTED:
                continue
            append_python_import_definitions(
                state,
                node,
                import_names,
                cfg_node.node_id,
                content,
            )
            continue
        if node.type == "assignment":
            cfg_node = cfg_node_for_syntax_node(graph, node)
            target = node.child_by_field_name("left")
            value = node.child_by_field_name("right")
            if (
                target is not None
                and value is not None
                and cfg_node.kind is not CFGNodeKind.UNSUPPORTED
            ):
                append_python_target_definitions(
                    state,
                    target,
                    DefinitionKind.ASSIGNMENT,
                    cfg_node.node_id,
                    content,
                )
                append_python_container_store_definitions(
                    state,
                    target,
                    cfg_node.node_id,
                    content,
                )
        elif node.type == "augmented_assignment":
            cfg_node = cfg_node_for_syntax_node(graph, node)
            target = node.child_by_field_name("left")
            if target is not None and cfg_node.kind is not CFGNodeKind.UNSUPPORTED:
                append_python_target_definitions(
                    state,
                    target,
                    DefinitionKind.AUGMENTED_ASSIGNMENT,
                    cfg_node.node_id,
                    content,
                )
                append_python_container_store_definitions(
                    state,
                    target,
                    cfg_node.node_id,
                    content,
                )
        elif node.type == "for_statement":
            target = node.child_by_field_name("left")
            if target is not None:
                target_cfg_node = cfg_node_for_syntax_node(graph, target)
                if target_cfg_node.kind is not CFGNodeKind.UNSUPPORTED:
                    append_python_target_definitions(
                        state,
                        target,
                        DefinitionKind.ITERATION_TARGET,
                        target_cfg_node.node_id,
                        content,
                    )
        elif node.type == "call":
            mutation = python_container_mutation_call(node)
            cfg_node = cfg_node_for_syntax_node(graph, node)
            if mutation is not None and cfg_node.kind is not CFGNodeKind.UNSUPPORTED:
                append_python_variable_definition(
                    state,
                    mutation[0],
                    DefinitionKind.CONTAINER_MUTATION,
                    cfg_node.node_id,
                    content,
                )
        elif node.type == "named_expression":
            state.unsupported.append(
                UnsupportedDataFlow(
                    "named_expression",
                    source_span_from_node(node),
                    "Walrus definition timing and scope are deferred.",
                )
            )
        if node.type in {"identifier", "keyword_identifier"}:
            cfg_node = cfg_node_for_syntax_node(graph, node)
            if cfg_node.kind is not CFGNodeKind.UNSUPPORTED:
                append_python_expression_uses(
                    state,
                    node,
                    cfg_node.node_id,
                    content,
                )
            continue
        if node.type == "conditional_expression":
            pending.extend(
                reversed(python_conditional_expression_arms(state, node))
            )
            continue
        pending.extend(reversed(node.named_children))
