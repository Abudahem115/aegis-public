"""Deterministic sort key for FunctionExceptionSemantics."""

from .function_exception_semantics import FunctionExceptionSemantics


def function_exception_semantics_order_key(
    function_semantics: FunctionExceptionSemantics,
) -> str:
    """Sort key based on definition ID."""

    return function_semantics.definition_id
