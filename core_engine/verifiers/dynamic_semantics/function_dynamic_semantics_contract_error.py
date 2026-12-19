"""Contract error checker for FunctionDynamicSemantics."""

from .dynamic_boundary_completeness import DynamicBoundaryCompleteness
from .dynamic_boundary_reason import DynamicBoundaryReason
from .dynamic_semantic_boundary_contract_error import (
    dynamic_semantic_boundary_contract_error,
)
from .dynamic_semantic_boundary_order_key import (
    dynamic_semantic_boundary_order_key,
)
from .function_dynamic_semantics import FunctionDynamicSemantics
from .limits import MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION


def function_dynamic_semantics_contract_error(
    function_semantics: FunctionDynamicSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
) -> str | None:
    """Validate that FunctionDynamicSemantics adheres to boundary and sort rules."""

    if (
        not isinstance(function_semantics.definition_id, str)
        or not function_semantics.definition_id
    ):
        return "FunctionDynamicSemantics.definition_id must be a non-empty string."
    if not isinstance(function_semantics.completeness, DynamicBoundaryCompleteness):
        return "FunctionDynamicSemantics.completeness must be a DynamicBoundaryCompleteness member."
    if not isinstance(function_semantics.boundaries, tuple):
        return "FunctionDynamicSemantics.boundaries must be a tuple."
    if len(function_semantics.boundaries) > MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION:
        return (
            f"FunctionDynamicSemantics has {len(function_semantics.boundaries)} boundaries, "
            f"exceeding the limit {MAX_DYNAMIC_BOUNDARIES_PER_FUNCTION}."
        )

    for boundary in function_semantics.boundaries:
        err = dynamic_semantic_boundary_contract_error(
            boundary,
            expected_module_id,
            expected_source_sha256,
        )
        if err is not None:
            return err
        if boundary.definition_id != function_semantics.definition_id:
            return (
                f"DynamicSemanticBoundary definition_id '{boundary.definition_id}' "
                f"does not match owning function '{function_semantics.definition_id}'."
            )

    sorted_boundaries = tuple(
        sorted(
            function_semantics.boundaries,
            key=dynamic_semantic_boundary_order_key,
        )
    )
    if function_semantics.boundaries != sorted_boundaries:
        return "FunctionDynamicSemantics.boundaries must be canonically ordered."

    for reason in function_semantics.uncertainty_reasons:
        if not isinstance(reason, DynamicBoundaryReason):
            return f"FunctionDynamicSemantics contains invalid uncertainty reason: {reason!r}."

    return None
