"""Reduce raw observations to one scored record per sample."""

from typing import Any

from .classify_outcome import classify_outcome
from .observation import Observation
from .outcome import GroundTruthLabel
from .rollup_sample import rollup_sample
from .scored_sample import ScoredSample


def score_samples(
    observations: list[Observation], adjudications: dict[str, dict[str, Any]]
) -> list[ScoredSample]:
    """Return one ScoredSample per sample, in stable sample_id order.

    Callers must have already refused an incomplete adjudication; this
    function assumes every observed sample has an approved record.
    """

    grouped: dict[str, list[Observation]] = {}
    for observation in observations:
        grouped.setdefault(observation.sample_id, []).append(observation)

    scored: list[ScoredSample] = []
    for sample_id, runs in sorted(grouped.items()):
        rollup = rollup_sample(sample_id, runs)
        record = adjudications[sample_id]
        scope_status = record["scope_status"]
        if rollup.observed_outcome is None:
            scored.append(
                ScoredSample(
                    sample_id=sample_id,
                    run_count=rollup.run_count,
                    failed_run_count=rollup.failed_run_count,
                    peaks=tuple(rollup.peaks),
                    scope_status=scope_status,
                    cell=None,
                    observed_outcome=None,
                    unscored_reason=(
                        rollup.disagreement_detail or "no single outcome"
                    ),
                )
            )
            continue
        label = (
            GroundTruthLabel.OUT_OF_SCOPE
            if scope_status == "out_of_scope"
            else GroundTruthLabel(record["security_ground_truth"])
        )
        scored.append(
            ScoredSample(
                sample_id=sample_id,
                run_count=rollup.run_count,
                failed_run_count=rollup.failed_run_count,
                peaks=tuple(rollup.peaks),
                scope_status=scope_status,
                cell=classify_outcome(label, rollup.observed_outcome),
                observed_outcome=rollup.observed_outcome,
                unscored_reason=None,
            )
        )
    return scored
