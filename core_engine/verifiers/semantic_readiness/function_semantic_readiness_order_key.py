"""Deterministic sort key for FunctionSemanticReadiness."""

from .function_semantic_readiness import FunctionSemanticReadiness


def function_semantic_readiness_order_key(
    readiness: FunctionSemanticReadiness,
) -> str:
    """Sort key based on definition ID."""

    return readiness.definition_id
