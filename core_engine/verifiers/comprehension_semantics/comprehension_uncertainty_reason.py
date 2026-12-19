"""Explicit typed reasons for comprehension uncertainties."""

from enum import StrEnum


class ComprehensionUncertaintyReason(StrEnum):
    """Typed reasons explaining unmodeled comprehension features or limits."""

    COMPREHENSION_FILTER_SEMANTICS_PARTIAL = "COMPREHENSION_FILTER_SEMANTICS_PARTIAL"
    NESTED_COMPREHENSION_NOT_FULLY_MODELED = "NESTED_COMPREHENSION_NOT_FULLY_MODELED"
    GENERATOR_EXPRESSION_LAZY_SEMANTICS_PARTIAL = (
        "GENERATOR_EXPRESSION_LAZY_SEMANTICS_PARTIAL"
    )
    COMPREHENSION_LIMIT_REACHED = "COMPREHENSION_LIMIT_REACHED"
