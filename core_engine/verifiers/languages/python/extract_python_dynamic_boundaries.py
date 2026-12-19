"""AST walker to extract dynamic semantic boundaries from Python function definitions."""

from tree_sitter import Node

from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...dynamic_semantics import (
    MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION,
    DynamicBoundaryCompleteness,
    DynamicBoundaryKind,
    DynamicBoundaryReason,
    DynamicSemanticBoundary,
    FunctionDynamicSemantics,
    dynamic_semantic_boundary_id,
    dynamic_semantic_boundary_order_key,
)


def extract_python_dynamic_boundaries(
    function_node: Node,
    module_id: str,
    definition_id: str,
    source_sha256: str,
    source_bytes: bytes,
) -> FunctionDynamicSemantics:
    """Extract all dynamic and unmodeled reflection constructs within one Python function."""

    boundaries: list[DynamicSemanticBoundary] = []
    limit_reached = False

    # Check for unresolved dynamic decorators on the function definition itself
    for child in function_node.children:
        if child.type == "decorator":
            # Check if decorator is a complex expression
            dec_child = child.child_by_field_name("decorator") or (
                child.named_children[0] if child.named_children else None
            )
            if dec_child is not None and dec_child.type == "call":
                # Check arguments
                arg_list = dec_child.child_by_field_name("arguments")
                if arg_list is not None and arg_list.named_child_count > 0:
                    dec_span = source_span_from_node(child)
                    dec_text = source_bytes[child.start_byte : child.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    b_id = dynamic_semantic_boundary_id(
                        module_id,
                        definition_id,
                        source_sha256,
                        DynamicBoundaryKind.UNRESOLVED_DECORATOR,
                        dec_span,
                        dec_text,
                    )
                    boundaries.append(
                        DynamicSemanticBoundary(
                            boundary_id=b_id,
                            module_id=module_id,
                            definition_id=definition_id,
                            source_sha256=source_sha256,
                            kind=DynamicBoundaryKind.UNRESOLVED_DECORATOR,
                            span=dec_span,
                            target_expression=dec_text,
                            completeness=DynamicBoundaryCompleteness.PARTIAL,
                            reason=DynamicBoundaryReason.UNRESOLVED_DECORATOR,
                        )
                    )

    body = function_node.child_by_field_name("body")
    if body is None:
        if not boundaries:
            return FunctionDynamicSemantics(
                definition_id=definition_id,
                boundaries=(),
                completeness=DynamicBoundaryCompleteness.COMPLETE,
                uncertainty_reasons=(),
            )
        sorted_boundaries = tuple(
            sorted(boundaries, key=dynamic_semantic_boundary_order_key)
        )
        return FunctionDynamicSemantics(
            definition_id=definition_id,
            boundaries=sorted_boundaries,
            completeness=DynamicBoundaryCompleteness.PARTIAL,
            uncertainty_reasons=tuple(sorted({b.reason for b in sorted_boundaries})),
        )

    # Track dynamic variable assignments to detect unresolved method dispatch
    dynamic_vars: set[str] = set()

    # Iterative stack traversal
    stack: list[Node] = [body]

    while stack:
        node = stack.pop()

        # Do not descend into nested inner function/class definitions
        if (
            node.type in {"function_definition", "class_definition"}
            and node != function_node
        ):
            continue

        # Check for assignment from getattr / dynamic call
        if node.type == "assignment":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if (
                left is not None
                and left.type == "identifier"
                and right is not None
                and right.type == "call"
            ):
                fn = right.child_by_field_name("function")
                if fn is not None:
                    fn_name = source_bytes[fn.start_byte : fn.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    if fn_name in {"getattr", "setattr"}:
                        var_name = source_bytes[left.start_byte : left.end_byte].decode(
                            "utf-8", errors="replace"
                        )
                        dynamic_vars.add(var_name)

            # Check monkey-patching via assignment: globals()[k] = ..., sys.modules[k] = ...
            if left is not None and left.type == "subscript":
                sub_val = left.child_by_field_name("value")
                if sub_val is not None:
                    sub_text = source_bytes[
                        sub_val.start_byte : sub_val.end_byte
                    ].decode("utf-8", errors="replace")
                    if sub_text in {
                        "globals()",
                        "locals()",
                        "sys.modules",
                        "builtins.__dict__",
                    } or sub_text.endswith(".__dict__"):
                        span = source_span_from_node(node)
                        target_text = source_bytes[
                            node.start_byte : node.end_byte
                        ].decode("utf-8", errors="replace")
                        b_id = dynamic_semantic_boundary_id(
                            module_id,
                            definition_id,
                            source_sha256,
                            DynamicBoundaryKind.MONKEY_PATCHING_DETECTED,
                            span,
                            target_text,
                        )
                        boundaries.append(
                            DynamicSemanticBoundary(
                                boundary_id=b_id,
                                module_id=module_id,
                                definition_id=definition_id,
                                source_sha256=source_sha256,
                                kind=DynamicBoundaryKind.MONKEY_PATCHING_DETECTED,
                                span=span,
                                target_expression=target_text,
                                completeness=DynamicBoundaryCompleteness.PARTIAL,
                                reason=DynamicBoundaryReason.MONKEY_PATCHING_DETECTED,
                            )
                        )
                        if len(boundaries) >= MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION:
                            limit_reached = True

        # Check for call nodes
        if node.type == "call":
            fn = node.child_by_field_name("function")
            if fn is not None:
                fn_text = source_bytes[fn.start_byte : fn.end_byte].decode(
                    "utf-8", errors="replace"
                )
                args = node.child_by_field_name("arguments")

                # 1. Dynamic code execution (eval, exec, compile)
                if fn_text in {"eval", "exec", "compile"}:
                    span = source_span_from_node(node)
                    target_text = source_bytes[node.start_byte : node.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    b_id = dynamic_semantic_boundary_id(
                        module_id,
                        definition_id,
                        source_sha256,
                        DynamicBoundaryKind.DYNAMIC_CODE_EXECUTION,
                        span,
                        target_text,
                    )
                    boundaries.append(
                        DynamicSemanticBoundary(
                            boundary_id=b_id,
                            module_id=module_id,
                            definition_id=definition_id,
                            source_sha256=source_sha256,
                            kind=DynamicBoundaryKind.DYNAMIC_CODE_EXECUTION,
                            span=span,
                            target_expression=target_text,
                            completeness=DynamicBoundaryCompleteness.PARTIAL,
                            reason=DynamicBoundaryReason.DYNAMIC_CODE_EXECUTION,
                        )
                    )
                    if len(boundaries) >= MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION:
                        limit_reached = True

                # 2. Dynamic import (importlib.import_module, __import__)
                elif fn_text in {
                    "importlib.import_module",
                    "__import__",
                    "import_module",
                }:
                    span = source_span_from_node(node)
                    target_text = source_bytes[node.start_byte : node.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    b_id = dynamic_semantic_boundary_id(
                        module_id,
                        definition_id,
                        source_sha256,
                        DynamicBoundaryKind.DYNAMIC_IMPORT,
                        span,
                        target_text,
                    )
                    boundaries.append(
                        DynamicSemanticBoundary(
                            boundary_id=b_id,
                            module_id=module_id,
                            definition_id=definition_id,
                            source_sha256=source_sha256,
                            kind=DynamicBoundaryKind.DYNAMIC_IMPORT,
                            span=span,
                            target_expression=target_text,
                            completeness=DynamicBoundaryCompleteness.PARTIAL,
                            reason=DynamicBoundaryReason.DYNAMIC_IMPORT,
                        )
                    )
                    if len(boundaries) >= MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION:
                        limit_reached = True

                # 3. Dynamic attribute access (getattr, setattr, delattr with dynamic name)
                elif fn_text in {"getattr", "setattr", "delattr"}:
                    is_dynamic_name = True
                    if args is not None and args.named_child_count >= 2:
                        second_arg = args.named_children[1]
                        if second_arg.type == "string":
                            is_dynamic_name = False
                    if is_dynamic_name:
                        span = source_span_from_node(node)
                        target_text = source_bytes[
                            node.start_byte : node.end_byte
                        ].decode("utf-8", errors="replace")
                        b_id = dynamic_semantic_boundary_id(
                            module_id,
                            definition_id,
                            source_sha256,
                            DynamicBoundaryKind.DYNAMIC_ATTRIBUTE_ACCESS,
                            span,
                            target_text,
                        )
                        boundaries.append(
                            DynamicSemanticBoundary(
                                boundary_id=b_id,
                                module_id=module_id,
                                definition_id=definition_id,
                                source_sha256=source_sha256,
                                kind=DynamicBoundaryKind.DYNAMIC_ATTRIBUTE_ACCESS,
                                span=span,
                                target_expression=target_text,
                                completeness=DynamicBoundaryCompleteness.PARTIAL,
                                reason=DynamicBoundaryReason.DYNAMIC_ATTRIBUTE_ACCESS,
                            )
                        )
                        if len(boundaries) >= MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION:
                            limit_reached = True

                # 4. Runtime code generation (types.FunctionType, types.CodeType)
                elif fn_text in {
                    "types.FunctionType",
                    "types.CodeType",
                    "FunctionType",
                    "CodeType",
                }:
                    span = source_span_from_node(node)
                    target_text = source_bytes[node.start_byte : node.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    b_id = dynamic_semantic_boundary_id(
                        module_id,
                        definition_id,
                        source_sha256,
                        DynamicBoundaryKind.RUNTIME_CODE_GENERATION,
                        span,
                        target_text,
                    )
                    boundaries.append(
                        DynamicSemanticBoundary(
                            boundary_id=b_id,
                            module_id=module_id,
                            definition_id=definition_id,
                            source_sha256=source_sha256,
                            kind=DynamicBoundaryKind.RUNTIME_CODE_GENERATION,
                            span=span,
                            target_expression=target_text,
                            completeness=DynamicBoundaryCompleteness.PARTIAL,
                            reason=DynamicBoundaryReason.RUNTIME_CODE_GENERATION,
                        )
                    )
                    if len(boundaries) >= MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION:
                        limit_reached = True

                # 5. Unresolved method dispatch
                elif fn_text in dynamic_vars or fn.type == "call":
                    span = source_span_from_node(node)
                    target_text = source_bytes[node.start_byte : node.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    b_id = dynamic_semantic_boundary_id(
                        module_id,
                        definition_id,
                        source_sha256,
                        DynamicBoundaryKind.UNRESOLVED_METHOD_DISPATCH,
                        span,
                        target_text,
                    )
                    boundaries.append(
                        DynamicSemanticBoundary(
                            boundary_id=b_id,
                            module_id=module_id,
                            definition_id=definition_id,
                            source_sha256=source_sha256,
                            kind=DynamicBoundaryKind.UNRESOLVED_METHOD_DISPATCH,
                            span=span,
                            target_expression=target_text,
                            completeness=DynamicBoundaryCompleteness.PARTIAL,
                            reason=DynamicBoundaryReason.UNRESOLVED_METHOD_DISPATCH,
                        )
                    )
                    if len(boundaries) >= MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION:
                        limit_reached = True

        for child in reversed(node.named_children):
            stack.append(child)

    if limit_reached:
        sorted_boundaries = tuple(
            sorted(
                boundaries[:MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION],
                key=dynamic_semantic_boundary_order_key,
            )
        )
        return FunctionDynamicSemantics(
            definition_id=definition_id,
            boundaries=sorted_boundaries,
            completeness=DynamicBoundaryCompleteness.PARTIAL,
            uncertainty_reasons=(DynamicBoundaryReason.DYNAMIC_BOUNDARY_LIMIT_REACHED,),
        )

    sorted_boundaries = tuple(
        sorted(boundaries, key=dynamic_semantic_boundary_order_key)
    )
    if not sorted_boundaries:
        return FunctionDynamicSemantics(
            definition_id=definition_id,
            boundaries=(),
            completeness=DynamicBoundaryCompleteness.COMPLETE,
            uncertainty_reasons=(),
        )

    # Sort unique reasons deterministically
    unique_reasons = tuple(sorted({b.reason for b in sorted_boundaries}))
    return FunctionDynamicSemantics(
        definition_id=definition_id,
        boundaries=sorted_boundaries,
        completeness=DynamicBoundaryCompleteness.PARTIAL,
        uncertainty_reasons=unique_reasons,
    )
