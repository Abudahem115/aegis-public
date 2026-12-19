"""AST walker to extract comprehension semantic facts from Python function definitions."""

from tree_sitter import Node

from ....parsers import SourceSpan
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...comprehension_semantics import (
    MAX_COMPREHENSIONS_PER_FUNCTION,
    ComprehensionBinding,
    ComprehensionCompleteness,
    ComprehensionKind,
    ComprehensionSemanticFact,
    ComprehensionUncertaintyReason,
    FunctionComprehensionSemantics,
    comprehension_binding_order_key,
    comprehension_semantic_fact_id,
    comprehension_semantic_fact_order_key,
)


def extract_python_comprehension_facts(
    function_node: Node,
    module_id: str,
    definition_id: str,
    source_sha256: str,
    source_bytes: bytes,
) -> FunctionComprehensionSemantics:
    """Extract all comprehension and generator expression facts within one Python function."""

    facts: list[ComprehensionSemanticFact] = []
    limit_reached = False

    body = function_node.child_by_field_name("body")
    if body is None:
        return FunctionComprehensionSemantics(
            definition_id=definition_id,
            facts=(),
            completeness=ComprehensionCompleteness.COMPLETE,
            uncertainty_reasons=(),
        )

    stack: list[Node] = [body]

    while stack:
        node = stack.pop()

        if (
            node.type in {"function_definition", "class_definition"}
            and node != function_node
        ):
            continue

        if node.type in {
            "list_comprehension",
            "set_comprehension",
            "dictionary_comprehension",
            "generator_expression",
        }:
            span = source_span_from_node(node)
            kind = ComprehensionKind.LIST
            if node.type == "set_comprehension":
                kind = ComprehensionKind.SET
            elif node.type == "dictionary_comprehension":
                kind = ComprehensionKind.DICT
            elif node.type == "generator_expression":
                kind = ComprehensionKind.GENERATOR

            body_child = node.child_by_field_name("body")
            key_span = None
            res_span = span

            if kind is ComprehensionKind.DICT:
                # In dictionary comprehension, the body is a pair (key: value)
                pair_node = body_child
                if pair_node is None:
                    for child in node.named_children:
                        if child.type == "pair":
                            pair_node = child
                            break
                if pair_node is not None and pair_node.type == "pair":
                    key_child = pair_node.child_by_field_name("key")
                    val_child = pair_node.child_by_field_name("value")
                    if key_child is not None:
                        key_span = source_span_from_node(key_child)
                    if val_child is not None:
                        res_span = source_span_from_node(val_child)
                elif body_child is not None:
                    res_span = source_span_from_node(body_child)
            elif body_child is not None:
                res_span = source_span_from_node(body_child)
            elif node.named_child_count > 0:
                res_span = source_span_from_node(node.named_children[0])

            # Extract loop clauses, bindings, iterables, and filters
            bindings: list[ComprehensionBinding] = []
            iterables: list[SourceSpan] = []
            filters: list[SourceSpan] = []
            for_clauses_count = 0

            # Scan named children for for_in_clause and for_clause
            for child in node.named_children:
                if child.type in {"for_in_clause", "for_clause"}:
                    for_clauses_count += 1
                    left = child.child_by_field_name("left")
                    right = child.child_by_field_name("right")

                    if left is not None:
                        # Extract loop targets (identifiers)
                        target_stack = [left]
                        while target_stack:
                            t_node = target_stack.pop()
                            if t_node.type == "identifier":
                                t_name = source_bytes[
                                    t_node.start_byte : t_node.end_byte
                                ].decode("utf-8", errors="replace")
                                t_span = source_span_from_node(t_node)
                                bindings.append(
                                    ComprehensionBinding(
                                        target_name=t_name,
                                        target_span=t_span,
                                    )
                                )
                            else:
                                for sub in reversed(t_node.named_children):
                                    target_stack.append(sub)

                    if right is not None:
                        iterables.append(source_span_from_node(right))

                elif child.type in {"if_clause"}:
                    filters.append(source_span_from_node(child))

            fact_uncertainties: list[ComprehensionUncertaintyReason] = []
            if filters:
                fact_uncertainties.append(
                    ComprehensionUncertaintyReason.COMPREHENSION_FILTER_SEMANTICS_PARTIAL
                )
            if for_clauses_count > 1:
                fact_uncertainties.append(
                    ComprehensionUncertaintyReason.NESTED_COMPREHENSION_NOT_FULLY_MODELED
                )
            if kind is ComprehensionKind.GENERATOR:
                fact_uncertainties.append(
                    ComprehensionUncertaintyReason.GENERATOR_EXPRESSION_LAZY_SEMANTICS_PARTIAL
                )

            fact_completeness = (
                ComprehensionCompleteness.PARTIAL
                if fact_uncertainties
                else ComprehensionCompleteness.COMPLETE
            )

            sorted_bindings = tuple(
                sorted(
                    bindings,
                    key=comprehension_binding_order_key,
                )
            )

            f_id = comprehension_semantic_fact_id(
                module_id,
                definition_id,
                source_sha256,
                kind,
                span,
                res_span,
                key_span,
                sorted_bindings,
            )

            facts.append(
                ComprehensionSemanticFact(
                    fact_id=f_id,
                    module_id=module_id,
                    definition_id=definition_id,
                    source_sha256=source_sha256,
                    kind=kind,
                    span=span,
                    result_expression_span=res_span,
                    key_expression_span=key_span,
                    bindings=sorted_bindings,
                    iterable_spans=tuple(iterables),
                    filter_spans=tuple(filters),
                    completeness=fact_completeness,
                    uncertainty_reasons=tuple(sorted(fact_uncertainties)),
                )
            )
            if len(facts) >= MAX_COMPREHENSIONS_PER_FUNCTION:
                limit_reached = True

        for child in reversed(node.named_children):
            stack.append(child)

    if limit_reached:
        sorted_facts = tuple(
            sorted(
                facts[:MAX_COMPREHENSIONS_PER_FUNCTION],
                key=comprehension_semantic_fact_order_key,
            )
        )
        return FunctionComprehensionSemantics(
            definition_id=definition_id,
            facts=sorted_facts,
            completeness=ComprehensionCompleteness.PARTIAL,
            uncertainty_reasons=(
                ComprehensionUncertaintyReason.COMPREHENSION_LIMIT_REACHED,
            ),
        )

    sorted_facts = tuple(sorted(facts, key=comprehension_semantic_fact_order_key))
    if not sorted_facts:
        return FunctionComprehensionSemantics(
            definition_id=definition_id,
            facts=(),
            completeness=ComprehensionCompleteness.COMPLETE,
            uncertainty_reasons=(),
        )

    all_uncertainties: set[ComprehensionUncertaintyReason] = set()
    fn_partial = False
    for fact in sorted_facts:
        if fact.completeness is not ComprehensionCompleteness.COMPLETE:
            fn_partial = True
        all_uncertainties.update(fact.uncertainty_reasons)

    return FunctionComprehensionSemantics(
        definition_id=definition_id,
        facts=sorted_facts,
        completeness=(
            ComprehensionCompleteness.PARTIAL
            if fn_partial
            else ComprehensionCompleteness.COMPLETE
        ),
        uncertainty_reasons=tuple(sorted(all_uncertainties)),
    )
