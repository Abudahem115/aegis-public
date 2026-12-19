"""Immutable comprehension semantics collection for one function."""

from dataclasses import dataclass

from .comprehension_completeness import ComprehensionCompleteness
from .comprehension_semantic_fact import ComprehensionSemanticFact
from .comprehension_uncertainty_reason import ComprehensionUncertaintyReason


@dataclass(frozen=True, slots=True)
class FunctionComprehensionSemantics:
    """Grouped comprehension facts and overall completeness for a function definition."""

    definition_id: str
    facts: tuple[ComprehensionSemanticFact, ...]
    completeness: ComprehensionCompleteness
    uncertainty_reasons: tuple[ComprehensionUncertaintyReason, ...]
