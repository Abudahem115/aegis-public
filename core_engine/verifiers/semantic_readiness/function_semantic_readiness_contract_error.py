"""Contract error checker for FunctionSemanticReadiness."""

from ..comprehension_semantics import ComprehensionCompleteness
from ..dynamic_semantics import DynamicBoundaryCompleteness
from ..exception_semantics import ExceptionBoundaryCompleteness
from ..literal_location_semantics import LiteralLocationCompleteness
from .function_semantic_readiness import FunctionSemanticReadiness
from .function_semantic_readiness_id import function_semantic_readiness_id
from .semantic_readiness_completeness import SemanticReadinessCompleteness


def function_semantic_readiness_contract_error(
    readiness: FunctionSemanticReadiness,
    expected_module_id: str,
    expected_source_sha256: str,
) -> str | None:
    """Validate that FunctionSemanticReadiness obeys contract invariants."""

    if not isinstance(readiness.readiness_id, str) or len(readiness.readiness_id) != 64:
        return "FunctionSemanticReadiness.readiness_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(readiness.module_id, str)
        or readiness.module_id != expected_module_id
    ):
        return f"FunctionSemanticReadiness.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(readiness.source_sha256, str)
        or readiness.source_sha256 != expected_source_sha256
    ):
        return f"FunctionSemanticReadiness.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(readiness.definition_id, str) or not readiness.definition_id:
        return "FunctionSemanticReadiness.definition_id must be a non-empty string."

    if not isinstance(readiness.exception_completeness, ExceptionBoundaryCompleteness):
        return "FunctionSemanticReadiness.exception_completeness must be an ExceptionBoundaryCompleteness member."
    if not isinstance(readiness.dynamic_completeness, DynamicBoundaryCompleteness):
        return "FunctionSemanticReadiness.dynamic_completeness must be a DynamicBoundaryCompleteness member."
    if not isinstance(readiness.comprehension_completeness, ComprehensionCompleteness):
        return "FunctionSemanticReadiness.comprehension_completeness must be a ComprehensionCompleteness member."
    if not isinstance(
        readiness.literal_location_completeness, LiteralLocationCompleteness
    ):
        return "FunctionSemanticReadiness.literal_location_completeness must be a LiteralLocationCompleteness member."
    if not isinstance(readiness.completeness, SemanticReadinessCompleteness):
        return "FunctionSemanticReadiness.completeness must be a SemanticReadinessCompleteness member."

    # Invariant: if any component is PARTIAL or uncertainty reasons exist, overall completeness must be PARTIAL
    any_partial = (
        readiness.exception_completeness is not ExceptionBoundaryCompleteness.COMPLETE
        or readiness.dynamic_completeness is not DynamicBoundaryCompleteness.COMPLETE
        or readiness.comprehension_completeness
        is not ComprehensionCompleteness.COMPLETE
        or readiness.literal_location_completeness
        is not LiteralLocationCompleteness.COMPLETE
        or bool(readiness.uncertainty_reasons)
    )
    if (
        any_partial
        and readiness.completeness is not SemanticReadinessCompleteness.PARTIAL
    ):
        return "FunctionSemanticReadiness must be PARTIAL when any component is PARTIAL or uncertainty reasons exist."
    if (
        not any_partial
        and readiness.completeness is not SemanticReadinessCompleteness.COMPLETE
    ):
        return "FunctionSemanticReadiness must be COMPLETE when all components are COMPLETE and no uncertainty reasons exist."

    if not isinstance(readiness.uncertainty_reasons, tuple):
        return "FunctionSemanticReadiness.uncertainty_reasons must be a tuple."
    for r in readiness.uncertainty_reasons:
        if not isinstance(r, str) or not r:
            return "FunctionSemanticReadiness.uncertainty_reasons must contain non-empty strings."

    expected_id = function_semantic_readiness_id(
        readiness.definition_id,
        readiness.module_id,
        readiness.source_sha256,
        readiness.exception_completeness,
        readiness.dynamic_completeness,
        readiness.comprehension_completeness,
        readiness.literal_location_completeness,
        readiness.completeness,
        readiness.uncertainty_reasons,
    )
    if readiness.readiness_id != expected_id:
        return (
            f"FunctionSemanticReadiness.readiness_id digest mismatch: "
            f"expected '{expected_id}', got '{readiness.readiness_id}'."
        )

    return None
