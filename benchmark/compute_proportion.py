"""Build one Proportion with its exact binomial interval."""

from .binomial_confidence_interval import binomial_confidence_interval
from .proportion import Proportion


def compute_proportion(
    name: str,
    numerator: int,
    denominator: int,
    *,
    confidence: float = 0.95,
    one_sided_upper: bool = False,
) -> Proportion:
    """Return the proportion, or an undefined one when nothing was measured."""

    if denominator == 0:
        # Undefined, not zero. A denominator of zero means the question was
        # never asked; reporting 0.0 would answer it falsely.
        return Proportion(name, numerator, 0, None, 0.0, 1.0, one_sided_upper)
    lower, upper = binomial_confidence_interval(
        numerator,
        denominator,
        confidence=confidence,
        one_sided_upper=one_sided_upper,
    )
    return Proportion(
        name,
        numerator,
        denominator,
        numerator / denominator,
        lower,
        upper,
        one_sided_upper,
    )
