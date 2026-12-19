"""Deterministic sort key for ComprehensionSemanticFact."""

from .comprehension_semantic_fact import ComprehensionSemanticFact


def comprehension_semantic_fact_order_key(
    fact: ComprehensionSemanticFact,
) -> tuple[int, int, str, str, str]:
    """Sort key based on source span, construct kind, definition ID, and fact ID."""

    return (
        fact.span.start_byte,
        fact.span.end_byte,
        fact.kind.value,
        fact.definition_id,
        fact.fact_id,
    )
