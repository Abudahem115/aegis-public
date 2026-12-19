"""Deterministic sort key for FunctionDynamicSemantics."""

from .function_dynamic_semantics import FunctionDynamicSemantics


def function_dynamic_semantics_order_key(
    function_semantics: FunctionDynamicSemantics,
) -> str:
    """Sort key based on definition ID."""

    return function_semantics.definition_id
