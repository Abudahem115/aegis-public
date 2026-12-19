"""Reduce five runs of one sample to a single security outcome.

Protocol section 7 requires exactly five runs per sample and treats a semantic
disagreement as a reportable defect. A sample therefore contributes ONE
security outcome, not five: counting each run separately would multiply one
sample into five table entries and shrink every confidence interval by a
factor it did not earn.

Memory and tool failures stay per run, because those genuinely vary between
identical runs and their rates are defined over executions.
"""

from dataclasses import dataclass

from .determinism_result import DETERMINISM_RUN_COUNT, determinism_result
from .observation import Observation
from .outcome import ObservedOutcome


@dataclass(frozen=True, slots=True)
class SampleRollup:
    """One sample reduced to a single outcome plus its per-run facts."""

    sample_id: str
    observed_outcome: ObservedOutcome | None
    deterministic: bool
    analysis_sha256: str | None
    run_count: int
    failed_run_count: int
    peaks: tuple[int | None, ...]
    disagreement_detail: str | None


def rollup_sample(
    sample_id: str, observations: list[Observation]
) -> SampleRollup:
    """Return the single scored outcome, or None when the sample has none."""

    ordered = sorted(observations, key=lambda value: value.run_index)
    indices = [value.run_index for value in ordered]
    expected = list(range(1, DETERMINISM_RUN_COUNT + 1))
    peaks = tuple(_peak(value) for value in ordered)
    failed = sum(
        1
        for value in ordered
        if value.observed_project_outcome == ObservedOutcome.TOOL_FAILURE.value
    )
    if indices != expected:
        return SampleRollup(
            sample_id, None, False, None, len(ordered), failed, peaks,
            f"Expected run indices {expected}, found {indices}.",
        )
    determinism = determinism_result(sample_id, ordered)
    if not determinism.deterministic:
        # Reported, retained, and left unscored: a sample with no single
        # answer must not be given one by majority vote.
        distinct = sorted(set(determinism.analysis_hashes))
        return SampleRollup(
            sample_id, None, False, None, len(ordered), failed, peaks,
            f"Runs disagreed; {len(distinct)} distinct semantic hashes.",
        )
    outcomes = {value.observed_project_outcome for value in ordered}
    if len(outcomes) != 1:
        return SampleRollup(
            sample_id, None, False, None, len(ordered), failed, peaks,
            "Runs share a semantic hash but disagree on the project outcome.",
        )
    single = outcomes.pop()
    try:
        observed = ObservedOutcome(single)
    except ValueError:
        observed = ObservedOutcome.TOOL_FAILURE
    return SampleRollup(
        sample_id, observed, True, determinism.analysis_hashes[0],
        len(ordered), failed, peaks, None,
    )


def _peak(observation: Observation) -> int | None:
    measurement = observation.memory_measurement
    if not isinstance(measurement, dict):
        return None
    value = measurement.get("peak_memory_bytes")
    return value if isinstance(value, int) else None
