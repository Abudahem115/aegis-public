"""Exact Clopper-Pearson binomial confidence bounds.

The protocol requires every reported proportion to carry a 95% interval, and
requires a one-sided exact upper bound for rare zero-count false-assurance
observations. Normal-approximation intervals are wrong exactly where this
matters most: at k=0 they collapse to the degenerate [0, 0], which would let a
report claim a zero false-assurance rate with no uncertainty at all.

Clopper-Pearson is computed here by bisection on the exact binomial CDF rather
than through a special-function library, so the result depends on nothing
beyond the standard library. Sample sizes are small enough that the exact sum
is cheap.
"""

import math
from collections.abc import Callable

_BISECTION_ITERATIONS = 200


def binomial_confidence_interval(
    successes: int,
    trials: int,
    *,
    confidence: float = 0.95,
    one_sided_upper: bool = False,
) -> tuple[float, float]:
    """Return the exact (lower, upper) bound for a binomial proportion."""

    if trials < 0 or successes < 0 or successes > trials:
        raise ValueError("successes must satisfy 0 <= successes <= trials.")
    if not 0.0 < confidence < 1.0:
        raise ValueError("confidence must lie strictly between 0 and 1.")
    if trials == 0:
        return (0.0, 1.0)
    alpha = 1.0 - confidence
    if one_sided_upper:
        lower = 0.0
        upper = (
            1.0
            if successes == trials
            else _solve(lambda p: _cdf_at_most(successes, trials, p) - alpha)
        )
        return (lower, upper)
    tail = alpha / 2.0
    lower = (
        0.0
        if successes == 0
        # P(X >= k) increases with p, so negate to keep the solver's
        # single monotone-decreasing contract rather than branching on
        # direction at the call site.
        else _solve(lambda p: tail - _cdf_at_least(successes, trials, p))
    )
    upper = (
        1.0
        if successes == trials
        else _solve(lambda p: _cdf_at_most(successes, trials, p) - tail)
    )
    return (lower, upper)


def _cdf_at_most(successes: int, trials: int, probability: float) -> float:
    """P(X <= successes) for X ~ Binomial(trials, probability)."""

    return sum(_pmf(k, trials, probability) for k in range(successes + 1))


def _cdf_at_least(successes: int, trials: int, probability: float) -> float:
    """P(X >= successes) for X ~ Binomial(trials, probability)."""

    return sum(_pmf(k, trials, probability) for k in range(successes, trials + 1))


def _pmf(successes: int, trials: int, probability: float) -> float:
    """Exact binomial probability mass, safe at probability 0 and 1."""

    if probability <= 0.0:
        return 1.0 if successes == 0 else 0.0
    if probability >= 1.0:
        return 1.0 if successes == trials else 0.0
    return (
        math.comb(trials, successes)
        * probability**successes
        * (1.0 - probability) ** (trials - successes)
    )


def _solve(function: Callable[[float], float]) -> float:
    """Bisect a monotone decreasing function on [0, 1] for its root."""

    low, high = 0.0, 1.0
    for _ in range(_BISECTION_ITERATIONS):
        middle = (low + high) / 2.0
        if function(middle) > 0:
            low = middle
        else:
            high = middle
    return (low + high) / 2.0
