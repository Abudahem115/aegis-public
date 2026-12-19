"""Deterministic sort key for DynamicSemanticBoundary."""

from .dynamic_semantic_boundary import DynamicSemanticBoundary


def dynamic_semantic_boundary_order_key(
    boundary: DynamicSemanticBoundary,
) -> tuple[int, int, str, str, str]:
    """Sort key based on source span, construct kind, definition ID, and boundary ID."""

    return (
        boundary.span.start_byte,
        boundary.span.end_byte,
        boundary.kind.value,
        boundary.definition_id,
        boundary.boundary_id,
    )
