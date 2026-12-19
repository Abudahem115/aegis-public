"""Immutable semantic fact for one comprehension construct."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .comprehension_binding import ComprehensionBinding
from .comprehension_completeness import ComprehensionCompleteness
from .comprehension_kind import ComprehensionKind
from .comprehension_uncertainty_reason import ComprehensionUncertaintyReason


@dataclass(frozen=True, slots=True)
class ComprehensionSemanticFact:
    """Explicit semantic fact for a Python comprehension or generator expression."""

    fact_id: str
    module_id: str
    definition_id: str
    source_sha256: str
    kind: ComprehensionKind
    span: SourceSpan
    result_expression_span: SourceSpan
    key_expression_span: SourceSpan | None
    bindings: tuple[ComprehensionBinding, ...]
    iterable_spans: tuple[SourceSpan, ...]
    filter_spans: tuple[SourceSpan, ...]
    completeness: ComprehensionCompleteness
    uncertainty_reasons: tuple[ComprehensionUncertaintyReason, ...]
