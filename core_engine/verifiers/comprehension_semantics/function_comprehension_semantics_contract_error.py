"""Contract error checker for FunctionComprehensionSemantics."""

from .comprehension_completeness import ComprehensionCompleteness
from .comprehension_semantic_fact_contract_error import (
    comprehension_semantic_fact_contract_error,
)
from .comprehension_semantic_fact_order_key import (
    comprehension_semantic_fact_order_key,
)
from .comprehension_uncertainty_reason import ComprehensionUncertaintyReason
from .function_comprehension_semantics import FunctionComprehensionSemantics
from .limits import MAX_COMPREHENSIONS_PER_FUNCTION


def function_comprehension_semantics_contract_error(
    function_semantics: FunctionComprehensionSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
) -> str | None:
    """Validate that FunctionComprehensionSemantics adheres to boundary and sort rules."""

    if (
        not isinstance(function_semantics.definition_id, str)
        or not function_semantics.definition_id
    ):
        return (
            "FunctionComprehensionSemantics.definition_id must be a non-empty string."
        )
    if not isinstance(function_semantics.completeness, ComprehensionCompleteness):
        return "FunctionComprehensionSemantics.completeness must be a ComprehensionCompleteness member."
    if not isinstance(function_semantics.facts, tuple):
        return "FunctionComprehensionSemantics.facts must be a tuple."
    if len(function_semantics.facts) > MAX_COMPREHENSIONS_PER_FUNCTION:
        return (
            f"FunctionComprehensionSemantics has {len(function_semantics.facts)} facts, "
            f"exceeding the limit {MAX_COMPREHENSIONS_PER_FUNCTION}."
        )

    for fact in function_semantics.facts:
        err = comprehension_semantic_fact_contract_error(
            fact,
            expected_module_id,
            expected_source_sha256,
        )
        if err is not None:
            return err
        if fact.definition_id != function_semantics.definition_id:
            return (
                f"ComprehensionSemanticFact definition_id '{fact.definition_id}' "
                f"does not match owning function '{function_semantics.definition_id}'."
            )

    sorted_facts = tuple(
        sorted(
            function_semantics.facts,
            key=comprehension_semantic_fact_order_key,
        )
    )
    if function_semantics.facts != sorted_facts:
        return "FunctionComprehensionSemantics.facts must be canonically ordered."

    for reason in function_semantics.uncertainty_reasons:
        if not isinstance(reason, ComprehensionUncertaintyReason):
            return f"FunctionComprehensionSemantics contains invalid uncertainty reason: {reason!r}."

    return None
