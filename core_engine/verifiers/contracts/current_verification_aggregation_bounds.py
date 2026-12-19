"""Canonical current hard bounds for verification aggregation."""

from .analysis_bound import AnalysisBound
from .verification_limits import (
    MAX_CONSTRAINT_EVALUATIONS_PER_RULE,
    MAX_RULE_UNCERTAINTY_REASONS,
    MAX_VERIFICATION_CONSTRAINT_EVALUATIONS,
    MAX_VERIFICATION_FINDINGS,
    MAX_VERIFICATION_RULE_EVALUATIONS,
    MAX_VERIFICATION_TEXT_LENGTH,
    MAX_VERIFICATION_UNCERTAINTY_REASONS,
)


def current_verification_aggregation_bounds() -> tuple[AnalysisBound, ...]:
    """Return explicitly named aggregation ceilings in canonical order."""

    return (
        AnalysisBound(
            "aggregation.max_constraint_evaluations_per_rule",
            MAX_CONSTRAINT_EVALUATIONS_PER_RULE,
        ),
        AnalysisBound(
            "aggregation.max_rule_evaluations",
            MAX_VERIFICATION_RULE_EVALUATIONS,
        ),
        AnalysisBound(
            "aggregation.max_rule_uncertainty_reasons",
            MAX_RULE_UNCERTAINTY_REASONS,
        ),
        AnalysisBound(
            "aggregation.max_total_constraint_evaluations",
            MAX_VERIFICATION_CONSTRAINT_EVALUATIONS,
        ),
        AnalysisBound(
            "aggregation.max_total_findings",
            MAX_VERIFICATION_FINDINGS,
        ),
        AnalysisBound(
            "aggregation.max_total_uncertainty_reasons",
            MAX_VERIFICATION_UNCERTAINTY_REASONS,
        ),
        AnalysisBound(
            "aggregation.max_value_text_length",
            MAX_VERIFICATION_TEXT_LENGTH,
        ),
    )
