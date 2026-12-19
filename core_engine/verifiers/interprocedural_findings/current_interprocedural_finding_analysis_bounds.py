"""Canonical current analysis-bounds profile for interprocedural finding evidence."""

from ..contracts import AnalysisBound
from .current_interprocedural_finding_analysis_bound_pairs import (
    CURRENT_INTERPROCEDURAL_FINDING_ANALYSIS_BOUND_PAIRS,
)


def current_interprocedural_finding_analysis_bounds() -> tuple[AnalysisBound, ...]:
    """Return every current hard interprocedural verifier bound in explicit name order."""

    return tuple(
        AnalysisBound(name, value)
        for name, value in CURRENT_INTERPROCEDURAL_FINDING_ANALYSIS_BOUND_PAIRS
    )
