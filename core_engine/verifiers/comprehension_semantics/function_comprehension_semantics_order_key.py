"""Deterministic sort key for FunctionComprehensionSemantics."""

from .function_comprehension_semantics import FunctionComprehensionSemantics


def function_comprehension_semantics_order_key(
    function_semantics: FunctionComprehensionSemantics,
) -> str:
    """Sort key based on definition ID."""

    return function_semantics.definition_id
