"""Contract error checker for ExceptionSemanticBoundary."""

from ...parsers import SourceSpan
from .exception_boundary_completeness import ExceptionBoundaryCompleteness
from .exception_construct_kind import ExceptionConstructKind
from .exception_semantic_boundary import ExceptionSemanticBoundary
from .exception_semantic_boundary_id import exception_semantic_boundary_id
from .exception_semantic_reason import ExceptionSemanticReason


def exception_semantic_boundary_contract_error(
    boundary: ExceptionSemanticBoundary,
    expected_module_id: str,
    expected_source_sha256: str,
) -> str | None:
    """Validate one ExceptionSemanticBoundary against contract invariants."""

    if not isinstance(boundary.boundary_id, str) or len(boundary.boundary_id) != 64:
        return "ExceptionSemanticBoundary.boundary_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(boundary.module_id, str)
        or boundary.module_id != expected_module_id
    ):
        return f"ExceptionSemanticBoundary.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(boundary.source_sha256, str)
        or boundary.source_sha256 != expected_source_sha256
    ):
        return f"ExceptionSemanticBoundary.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(boundary.definition_id, str) or not boundary.definition_id:
        return "ExceptionSemanticBoundary.definition_id must be a non-empty string."
    if not isinstance(boundary.construct_kind, ExceptionConstructKind):
        return "ExceptionSemanticBoundary.construct_kind must be an ExceptionConstructKind enum member."
    if not isinstance(boundary.span, SourceSpan):
        return "ExceptionSemanticBoundary.span must be a SourceSpan."
    if boundary.span.start_byte > boundary.span.end_byte:
        return "ExceptionSemanticBoundary.span start_byte cannot exceed end_byte."
    if boundary.owning_try_boundary_id is not None:
        if (
            not isinstance(boundary.owning_try_boundary_id, str)
            or len(boundary.owning_try_boundary_id) != 64
        ):
            return "ExceptionSemanticBoundary.owning_try_boundary_id must be a 64-char hex string or None."
        if boundary.construct_kind is ExceptionConstructKind.TRY:
            return "ExceptionSemanticBoundary of kind TRY cannot have an owning_try_boundary_id."
    elif boundary.construct_kind in {
        ExceptionConstructKind.EXCEPT,
        ExceptionConstructKind.ELSE,
        ExceptionConstructKind.FINALLY,
    }:
        return f"ExceptionSemanticBoundary of kind {boundary.construct_kind.value} must specify an owning_try_boundary_id."
    if not isinstance(boundary.affects_control_flow, bool):
        return "ExceptionSemanticBoundary.affects_control_flow must be a boolean."
    if not isinstance(boundary.completeness, ExceptionBoundaryCompleteness):
        return "ExceptionSemanticBoundary.completeness must be an ExceptionBoundaryCompleteness member."
    if not isinstance(boundary.reason, ExceptionSemanticReason):
        return "ExceptionSemanticBoundary.reason must be an ExceptionSemanticReason member."

    expected_id = exception_semantic_boundary_id(
        boundary.module_id,
        boundary.definition_id,
        boundary.source_sha256,
        boundary.construct_kind,
        boundary.span,
        boundary.owning_try_boundary_id,
    )
    if boundary.boundary_id != expected_id:
        return f"ExceptionSemanticBoundary.boundary_id digest mismatch: expected '{expected_id}', got '{boundary.boundary_id}'."

    return None
