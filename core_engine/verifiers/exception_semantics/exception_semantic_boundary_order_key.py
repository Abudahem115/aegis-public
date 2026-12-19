"""Deterministic sort key for ExceptionSemanticBoundary."""

from .exception_semantic_boundary import ExceptionSemanticBoundary


def exception_semantic_boundary_order_key(
    boundary: ExceptionSemanticBoundary,
) -> tuple[int, int, str, str, str]:
    """Sort key based on source position, construct kind, definition ID, and boundary ID."""

    return (
        boundary.span.start_byte,
        boundary.span.end_byte,
        boundary.construct_kind.value,
        boundary.definition_id,
        boundary.boundary_id,
    )
