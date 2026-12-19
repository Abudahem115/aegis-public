"""Immutable semantic readiness evaluation for one function."""

from dataclasses import dataclass

from ..comprehension_semantics import ComprehensionCompleteness
from ..dynamic_semantics import DynamicBoundaryCompleteness
from ..exception_semantics import ExceptionBoundaryCompleteness
from ..literal_location_semantics import LiteralLocationCompleteness
from .semantic_readiness_completeness import SemanticReadinessCompleteness


@dataclass(frozen=True, slots=True)
class FunctionSemanticReadiness:
    """Aggregated semantic readiness status for a single function definition."""

    definition_id: str
    module_id: str
    source_sha256: str
    exception_completeness: ExceptionBoundaryCompleteness
    dynamic_completeness: DynamicBoundaryCompleteness
    comprehension_completeness: ComprehensionCompleteness
    literal_location_completeness: LiteralLocationCompleteness
    completeness: SemanticReadinessCompleteness
    uncertainty_reasons: tuple[str, ...]
    readiness_id: str
