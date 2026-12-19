"""Contract error checker for DynamicSemanticBoundary."""

from ...parsers import SourceSpan
from .dynamic_boundary_completeness import DynamicBoundaryCompleteness
from .dynamic_boundary_kind import DynamicBoundaryKind
from .dynamic_boundary_reason import DynamicBoundaryReason
from .dynamic_semantic_boundary import DynamicSemanticBoundary
from .dynamic_semantic_boundary_id import dynamic_semantic_boundary_id


def dynamic_semantic_boundary_contract_error(
    boundary: DynamicSemanticBoundary,
    expected_module_id: str,
    expected_source_sha256: str,
) -> str | None:
    """Validate one DynamicSemanticBoundary against contract invariants."""

    if not isinstance(boundary.boundary_id, str) or len(boundary.boundary_id) != 64:
        return "DynamicSemanticBoundary.boundary_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(boundary.module_id, str)
        or boundary.module_id != expected_module_id
    ):
        return f"DynamicSemanticBoundary.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(boundary.source_sha256, str)
        or boundary.source_sha256 != expected_source_sha256
    ):
        return f"DynamicSemanticBoundary.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(boundary.definition_id, str) or not boundary.definition_id:
        return "DynamicSemanticBoundary.definition_id must be a non-empty string."
    if not isinstance(boundary.kind, DynamicBoundaryKind):
        return "DynamicSemanticBoundary.kind must be a DynamicBoundaryKind enum member."
    if not isinstance(boundary.span, SourceSpan):
        return "DynamicSemanticBoundary.span must be a SourceSpan."
    if boundary.span.start_byte > boundary.span.end_byte:
        return "DynamicSemanticBoundary.span start_byte cannot exceed end_byte."
    if boundary.target_expression is not None and not isinstance(
        boundary.target_expression, str
    ):
        return "DynamicSemanticBoundary.target_expression must be a string or None."
    if not isinstance(boundary.completeness, DynamicBoundaryCompleteness):
        return "DynamicSemanticBoundary.completeness must be a DynamicBoundaryCompleteness member."
    if not isinstance(boundary.reason, DynamicBoundaryReason):
        return "DynamicSemanticBoundary.reason must be a DynamicBoundaryReason member."

    expected_id = dynamic_semantic_boundary_id(
        boundary.module_id,
        boundary.definition_id,
        boundary.source_sha256,
        boundary.kind,
        boundary.span,
        boundary.target_expression,
    )
    if boundary.boundary_id != expected_id:
        return f"DynamicSemanticBoundary.boundary_id digest mismatch: expected '{expected_id}', got '{boundary.boundary_id}'."

    return None
