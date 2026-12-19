"""Immutable dynamic semantics collection for one function."""

from dataclasses import dataclass

from .dynamic_boundary_completeness import DynamicBoundaryCompleteness
from .dynamic_boundary_reason import DynamicBoundaryReason
from .dynamic_semantic_boundary import DynamicSemanticBoundary


@dataclass(frozen=True, slots=True)
class FunctionDynamicSemantics:
    """Grouped dynamic boundaries and overall completeness for a function definition."""

    definition_id: str
    boundaries: tuple[DynamicSemanticBoundary, ...]
    completeness: DynamicBoundaryCompleteness
    uncertainty_reasons: tuple[DynamicBoundaryReason, ...]
