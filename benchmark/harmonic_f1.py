"""End-to-end F1 from precision and recall, undefined when either is."""

from .proportion import Proportion


def harmonic_f1(precision: Proportion, recall: Proportion) -> float | None:
    """Return the harmonic mean, or None when it is not defined.

    No confidence interval is attached: F1 is a ratio of ratios, not a
    binomial proportion, so a Clopper-Pearson interval would be unsound here.
    """

    if precision.value is None or recall.value is None:
        return None
    total = precision.value + recall.value
    if total == 0.0:
        return 0.0
    return 2.0 * precision.value * recall.value / total
