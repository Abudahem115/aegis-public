"""AST walker to extract exception semantic boundaries from Python function definitions."""

from tree_sitter import Node

from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...exception_semantics import (
    MAX_EXCEPTION_BOUNDARIES_PER_FUNCTION,
    ExceptionBoundaryCompleteness,
    ExceptionConstructKind,
    ExceptionSemanticBoundary,
    ExceptionSemanticReason,
    FunctionExceptionSemantics,
    exception_semantic_boundary_id,
    exception_semantic_boundary_order_key,
)


def extract_python_exception_boundaries(
    function_node: Node,
    module_id: str,
    definition_id: str,
    source_sha256: str,
) -> FunctionExceptionSemantics:
    """Extract all exception-sensitive constructs within one Python function iteratively."""

    boundaries: list[ExceptionSemanticBoundary] = []
    limit_reached = False

    body = function_node.child_by_field_name("body")
    if body is None:
        return FunctionExceptionSemantics(
            definition_id=definition_id,
            boundaries=(),
            completeness=ExceptionBoundaryCompleteness.COMPLETE,
            uncertainty_reasons=(),
        )

    # Stack holds (node, enclosing_try_id)
    stack: list[tuple[Node, str | None]] = [(body, None)]

    while stack:
        node, enclosing_try_id = stack.pop()

        if (
            node.type in {"function_definition", "class_definition", "lambda"}
            and node != function_node
        ):
            continue

        if node.type == "try_statement":
            span = source_span_from_node(node)
            b_id = exception_semantic_boundary_id(
                module_id,
                definition_id,
                source_sha256,
                ExceptionConstructKind.TRY,
                span,
                None,
            )
            boundaries.append(
                ExceptionSemanticBoundary(
                    boundary_id=b_id,
                    module_id=module_id,
                    definition_id=definition_id,
                    source_sha256=source_sha256,
                    construct_kind=ExceptionConstructKind.TRY,
                    span=span,
                    owning_try_boundary_id=None,
                    affects_control_flow=True,
                    completeness=ExceptionBoundaryCompleteness.PARTIAL,
                    reason=ExceptionSemanticReason.EXCEPTION_FLOW_NOT_MODELED,
                )
            )
            if len(boundaries) >= MAX_EXCEPTION_BOUNDARIES_PER_FUNCTION:
                limit_reached = True

            # Process clauses and body in reverse order for LIFO traversal
            for child in reversed(node.named_children):
                if child.type == "except_clause":
                    c_span = source_span_from_node(child)
                    c_id = exception_semantic_boundary_id(
                        module_id,
                        definition_id,
                        source_sha256,
                        ExceptionConstructKind.EXCEPT,
                        c_span,
                        b_id,
                    )
                    boundaries.append(
                        ExceptionSemanticBoundary(
                            boundary_id=c_id,
                            module_id=module_id,
                            definition_id=definition_id,
                            source_sha256=source_sha256,
                            construct_kind=ExceptionConstructKind.EXCEPT,
                            span=c_span,
                            owning_try_boundary_id=b_id,
                            affects_control_flow=True,
                            completeness=ExceptionBoundaryCompleteness.PARTIAL,
                            reason=ExceptionSemanticReason.EXCEPTION_FLOW_NOT_MODELED,
                        )
                    )
                    if len(boundaries) >= MAX_EXCEPTION_BOUNDARIES_PER_FUNCTION:
                        limit_reached = True
                    for sub in reversed(child.named_children):
                        stack.append((sub, b_id))
                elif child.type == "finally_clause":
                    c_span = source_span_from_node(child)
                    c_id = exception_semantic_boundary_id(
                        module_id,
                        definition_id,
                        source_sha256,
                        ExceptionConstructKind.FINALLY,
                        c_span,
                        b_id,
                    )
                    boundaries.append(
                        ExceptionSemanticBoundary(
                            boundary_id=c_id,
                            module_id=module_id,
                            definition_id=definition_id,
                            source_sha256=source_sha256,
                            construct_kind=ExceptionConstructKind.FINALLY,
                            span=c_span,
                            owning_try_boundary_id=b_id,
                            affects_control_flow=True,
                            completeness=ExceptionBoundaryCompleteness.PARTIAL,
                            reason=ExceptionSemanticReason.EXCEPTION_FLOW_NOT_MODELED,
                        )
                    )
                    if len(boundaries) >= MAX_EXCEPTION_BOUNDARIES_PER_FUNCTION:
                        limit_reached = True
                    for sub in reversed(child.named_children):
                        stack.append((sub, b_id))
                elif child.type == "else_clause":
                    c_span = source_span_from_node(child)
                    c_id = exception_semantic_boundary_id(
                        module_id,
                        definition_id,
                        source_sha256,
                        ExceptionConstructKind.ELSE,
                        c_span,
                        b_id,
                    )
                    boundaries.append(
                        ExceptionSemanticBoundary(
                            boundary_id=c_id,
                            module_id=module_id,
                            definition_id=definition_id,
                            source_sha256=source_sha256,
                            construct_kind=ExceptionConstructKind.ELSE,
                            span=c_span,
                            owning_try_boundary_id=b_id,
                            affects_control_flow=True,
                            completeness=ExceptionBoundaryCompleteness.PARTIAL,
                            reason=ExceptionSemanticReason.EXCEPTION_FLOW_NOT_MODELED,
                        )
                    )
                    if len(boundaries) >= MAX_EXCEPTION_BOUNDARIES_PER_FUNCTION:
                        limit_reached = True
                    for sub in reversed(child.named_children):
                        stack.append((sub, b_id))
                else:
                    stack.append((child, b_id))
            continue

        if node.type == "raise_statement":
            span = source_span_from_node(node)
            b_id = exception_semantic_boundary_id(
                module_id,
                definition_id,
                source_sha256,
                ExceptionConstructKind.RAISE,
                span,
                enclosing_try_id,
            )
            boundaries.append(
                ExceptionSemanticBoundary(
                    boundary_id=b_id,
                    module_id=module_id,
                    definition_id=definition_id,
                    source_sha256=source_sha256,
                    construct_kind=ExceptionConstructKind.RAISE,
                    span=span,
                    owning_try_boundary_id=enclosing_try_id,
                    affects_control_flow=True,
                    completeness=ExceptionBoundaryCompleteness.PARTIAL,
                    reason=ExceptionSemanticReason.EXCEPTION_FLOW_NOT_MODELED,
                )
            )
            if len(boundaries) >= MAX_EXCEPTION_BOUNDARIES_PER_FUNCTION:
                limit_reached = True

        for child in reversed(node.named_children):
            stack.append((child, enclosing_try_id))

    if limit_reached:
        sorted_boundaries = tuple(
            sorted(
                boundaries[:MAX_EXCEPTION_BOUNDARIES_PER_FUNCTION],
                key=exception_semantic_boundary_order_key,
            )
        )
        return FunctionExceptionSemantics(
            definition_id=definition_id,
            boundaries=sorted_boundaries,
            completeness=ExceptionBoundaryCompleteness.PARTIAL,
            uncertainty_reasons=(
                ExceptionSemanticReason.EXCEPTION_BOUNDARY_LIMIT_REACHED,
            ),
        )

    sorted_boundaries = tuple(
        sorted(
            boundaries,
            key=exception_semantic_boundary_order_key,
        )
    )
    if not sorted_boundaries:
        return FunctionExceptionSemantics(
            definition_id=definition_id,
            boundaries=(),
            completeness=ExceptionBoundaryCompleteness.COMPLETE,
            uncertainty_reasons=(),
        )

    return FunctionExceptionSemantics(
        definition_id=definition_id,
        boundaries=sorted_boundaries,
        completeness=ExceptionBoundaryCompleteness.PARTIAL,
        uncertainty_reasons=(ExceptionSemanticReason.EXCEPTION_FLOW_NOT_MODELED,),
    )
