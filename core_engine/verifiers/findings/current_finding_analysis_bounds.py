"""Canonical current analysis-bounds profile for local finding evidence."""

from ..contracts import AnalysisBound
from .current_finding_analysis_bound_pairs import (
    CURRENT_FINDING_ANALYSIS_BOUND_PAIRS,
)


def current_finding_analysis_bounds() -> tuple[AnalysisBound, ...]:
    """Return every current hard verifier bound in explicit name order."""

    return tuple(
        AnalysisBound(name, value)
        for name, value in CURRENT_FINDING_ANALYSIS_BOUND_PAIRS
    )
