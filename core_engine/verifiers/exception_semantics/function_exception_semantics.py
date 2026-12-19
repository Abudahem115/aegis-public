"""Immutable exception semantics collection for one function."""

from dataclasses import dataclass

from .exception_boundary_completeness import ExceptionBoundaryCompleteness
from .exception_semantic_boundary import ExceptionSemanticBoundary
from .exception_semantic_reason import ExceptionSemanticReason


@dataclass(frozen=True, slots=True)
class FunctionExceptionSemantics:
    """Grouped exception boundaries and overall completeness for a function definition."""

    definition_id: str
    boundaries: tuple[ExceptionSemanticBoundary, ...]
    completeness: ExceptionBoundaryCompleteness
    uncertainty_reasons: tuple[ExceptionSemanticReason, ...]
