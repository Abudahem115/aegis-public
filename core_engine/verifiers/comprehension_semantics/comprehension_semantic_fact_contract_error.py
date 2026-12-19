"""Contract error checker for ComprehensionSemanticFact."""

from ...parsers import SourceSpan
from .comprehension_binding_contract_error import (
    comprehension_binding_contract_error,
)
from .comprehension_completeness import ComprehensionCompleteness
from .comprehension_kind import ComprehensionKind
from .comprehension_semantic_fact import ComprehensionSemanticFact
from .comprehension_semantic_fact_id import comprehension_semantic_fact_id
from .comprehension_uncertainty_reason import ComprehensionUncertaintyReason


def comprehension_semantic_fact_contract_error(
    fact: ComprehensionSemanticFact,
    expected_module_id: str,
    expected_source_sha256: str,
) -> str | None:
    """Validate one ComprehensionSemanticFact against contract invariants."""

    if not isinstance(fact.fact_id, str) or len(fact.fact_id) != 64:
        return "ComprehensionSemanticFact.fact_id must be a 64-character SHA-256 hex string."
    if not isinstance(fact.module_id, str) or fact.module_id != expected_module_id:
        return f"ComprehensionSemanticFact.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(fact.source_sha256, str)
        or fact.source_sha256 != expected_source_sha256
    ):
        return f"ComprehensionSemanticFact.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(fact.definition_id, str) or not fact.definition_id:
        return "ComprehensionSemanticFact.definition_id must be a non-empty string."
    if not isinstance(fact.kind, ComprehensionKind):
        return "ComprehensionSemanticFact.kind must be a ComprehensionKind enum member."
    if not isinstance(fact.span, SourceSpan):
        return "ComprehensionSemanticFact.span must be a SourceSpan."
    if fact.span.start_byte > fact.span.end_byte:
        return "ComprehensionSemanticFact.span start_byte cannot exceed end_byte."
    if not isinstance(fact.result_expression_span, SourceSpan):
        return "ComprehensionSemanticFact.result_expression_span must be a SourceSpan."
    if fact.kind is ComprehensionKind.DICT:
        if not isinstance(fact.key_expression_span, SourceSpan):
            return "ComprehensionSemanticFact of kind DICT must specify key_expression_span."
    elif fact.key_expression_span is not None:
        return f"ComprehensionSemanticFact of kind {fact.kind.value} cannot specify key_expression_span."

    if not isinstance(fact.bindings, tuple):
        return "ComprehensionSemanticFact.bindings must be a tuple."
    for b in fact.bindings:
        err = comprehension_binding_contract_error(b)
        if err is not None:
            return err

    if not isinstance(fact.iterable_spans, tuple):
        return "ComprehensionSemanticFact.iterable_spans must be a tuple."
    for s in fact.iterable_spans:
        if not isinstance(s, SourceSpan):
            return "ComprehensionSemanticFact.iterable_spans must contain SourceSpan instances."

    if not isinstance(fact.filter_spans, tuple):
        return "ComprehensionSemanticFact.filter_spans must be a tuple."
    for s in fact.filter_spans:
        if not isinstance(s, SourceSpan):
            return "ComprehensionSemanticFact.filter_spans must contain SourceSpan instances."

    if not isinstance(fact.completeness, ComprehensionCompleteness):
        return "ComprehensionSemanticFact.completeness must be a ComprehensionCompleteness member."
    if not isinstance(fact.uncertainty_reasons, tuple):
        return "ComprehensionSemanticFact.uncertainty_reasons must be a tuple."
    for reason in fact.uncertainty_reasons:
        if not isinstance(reason, ComprehensionUncertaintyReason):
            return f"ComprehensionSemanticFact contains invalid uncertainty reason: {reason!r}."

    expected_id = comprehension_semantic_fact_id(
        fact.module_id,
        fact.definition_id,
        fact.source_sha256,
        fact.kind,
        fact.span,
        fact.result_expression_span,
        fact.key_expression_span,
        fact.bindings,
    )
    if fact.fact_id != expected_id:
        return f"ComprehensionSemanticFact.fact_id digest mismatch: expected '{expected_id}', got '{fact.fact_id}'."

    return None
