"""Contract error checker for FunctionExceptionSemantics."""

from .exception_boundary_completeness import ExceptionBoundaryCompleteness
from .exception_construct_kind import ExceptionConstructKind
from .exception_semantic_boundary_contract_error import (
    exception_semantic_boundary_contract_error,
)
from .exception_semantic_boundary_order_key import (
    exception_semantic_boundary_order_key,
)
from .exception_semantic_reason import ExceptionSemanticReason
from .function_exception_semantics import FunctionExceptionSemantics


def function_exception_semantics_contract_error(
    function_semantics: FunctionExceptionSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
) -> str | None:
    """Validate one FunctionExceptionSemantics against contract invariants."""

    if (
        not isinstance(function_semantics.definition_id, str)
        or not function_semantics.definition_id
    ):
        return "FunctionExceptionSemantics.definition_id must be a non-empty string."
    if not isinstance(function_semantics.completeness, ExceptionBoundaryCompleteness):
        return "FunctionExceptionSemantics.completeness must be an ExceptionBoundaryCompleteness member."
    if not isinstance(function_semantics.boundaries, tuple):
        return "FunctionExceptionSemantics.boundaries must be a tuple."
    if not isinstance(function_semantics.uncertainty_reasons, tuple):
        return "FunctionExceptionSemantics.uncertainty_reasons must be a tuple."

    sorted_boundaries = tuple(
        sorted(
            function_semantics.boundaries,
            key=exception_semantic_boundary_order_key,
        )
    )
    if function_semantics.boundaries != sorted_boundaries:
        return "FunctionExceptionSemantics.boundaries must be strictly sorted."

    try_ids = {
        b.boundary_id
        for b in function_semantics.boundaries
        if b.construct_kind is ExceptionConstructKind.TRY
    }

    for b in function_semantics.boundaries:
        if b.definition_id != function_semantics.definition_id:
            return f"Boundary definition_id '{b.definition_id}' does not match function '{function_semantics.definition_id}'."
        err = exception_semantic_boundary_contract_error(
            b,
            expected_module_id,
            expected_source_sha256,
        )
        if err is not None:
            return err
        if (
            b.owning_try_boundary_id is not None
            and b.owning_try_boundary_id not in try_ids
        ):
            return f"Boundary owning_try_boundary_id '{b.owning_try_boundary_id}' does not exist in function try blocks."

    for reason in function_semantics.uncertainty_reasons:
        if not isinstance(reason, ExceptionSemanticReason):
            return "FunctionExceptionSemantics uncertainty_reasons elements must be ExceptionSemanticReason members."

    return None
