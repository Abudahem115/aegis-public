"""Summarize repeat memory measurements under the corrected G3 rule."""

import statistics
from dataclasses import dataclass

# A run beyond this multiple of the median is a suspected page-cache artefact.
# Grounded in observation: steady state clusters within ~1.1% while outliers
# have appeared at ~2.2-2.3x, with the trigger uncharacterised.
OUTLIER_MEDIAN_MULTIPLE: float = 2.0


@dataclass(frozen=True, slots=True)
class MemorySummary:
    """Central value, spread, and flagged outliers -- never a lone number.

    G3 forbids presenting a single run as the engine's memory cost, and
    forbids silently discarding an outlier. Both the retained values and the
    suspected artefacts are kept so a reader sees what was excluded.
    """

    observations: tuple[int, ...]
    median_bytes: int | None
    minimum_bytes: int | None
    maximum_bytes: int | None
    spread_ratio: float | None
    suspected_artefacts: tuple[int, ...]
    measured_run_count: int
    unavailable_run_count: int


def memory_summary(observations: list[int | None]) -> MemorySummary:
    """Return the summary, treating None as unavailable rather than zero."""

    measured = [value for value in observations if value is not None]
    unavailable = len(observations) - len(measured)
    if not measured:
        return MemorySummary((), None, None, None, None, (), 0, unavailable)
    median = int(statistics.median(measured))
    threshold = median * OUTLIER_MEDIAN_MULTIPLE
    artefacts = tuple(sorted(v for v in measured if v > threshold))
    lowest, highest = min(measured), max(measured)
    spread = (highest - lowest) / median if median else None
    return MemorySummary(
        tuple(sorted(measured)),
        median,
        lowest,
        highest,
        spread,
        artefacts,
        len(measured),
        unavailable,
    )
