"""Abort an analysis whose corpus is not fully and validly adjudicated.

Dropping unreviewed samples and reporting the rest would produce metrics
that look complete over a corpus that was never fully reviewed, so an
unresolved adjudication aborts the experiment instead.
"""

from typing import Any

from .experiment_abort_error import ExperimentAbortError
from .failure_reasons import ExperimentAbortReason
from .observation import Observation
from .validate_observation import (
    ObservationValidationError,
    validate_observation,
)


def refuse_unless_fully_adjudicated(
    observations: list[Observation], adjudications: dict[str, dict[str, Any]]
) -> None:
    """Abort unless observations exactly cover valid adjudicated ground truth."""

    problems: list[tuple[ExperimentAbortReason, str]] = []
    observed_ids = {observation.sample_id for observation in observations}
    adjudicated_ids = set(adjudications)
    missing = sorted(adjudicated_ids - observed_ids)
    unexpected = sorted(observed_ids - adjudicated_ids)
    if missing or unexpected:
        problems.append(
            (
                ExperimentAbortReason.CORPUS_COVERAGE_MISMATCH,
                f"missing observations={missing[:20]}; "
                f"unexpected observations={unexpected[:20]}.",
            )
        )

    for observation in observations:
        try:
            validate_observation(observation)
        except ObservationValidationError as error:
            problems.append(
                (ExperimentAbortReason.OBSERVATION_INVALID, str(error))
            )

    for sample_id in sorted(adjudicated_ids):
        record = adjudications.get(sample_id)
        if record is None:
            problems.append(
                (
                    ExperimentAbortReason.ADJUDICATION_NOT_APPROVED,
                    f"{sample_id} has no adjudication record.",
                )
            )
            continue
        if record.get("adjudication_status") != "APPROVED":
            problems.append(
                (
                    ExperimentAbortReason.ADJUDICATION_NOT_APPROVED,
                    f"{sample_id} is {record.get('adjudication_status')}.",
                )
            )
        if not record.get("reviewer"):
            problems.append(
                (
                    ExperimentAbortReason.MISSING_REVIEWER,
                    f"{sample_id} names no reviewer.",
                )
            )
        if not record.get("review_date"):
            problems.append(
                (
                    ExperimentAbortReason.MISSING_REVIEW_DATE,
                    f"{sample_id} records no review date.",
                )
            )
        scope_status = record.get("scope_status")
        security_ground_truth = record.get("security_ground_truth")
        if scope_status not in {"in_scope", "out_of_scope"}:
            problems.append(
                (
                    ExperimentAbortReason.MISSING_GROUND_TRUTH,
                    f"{sample_id} has invalid scope_status={scope_status!r}.",
                )
            )
        if security_ground_truth not in {"vulnerable", "safe"}:
            problems.append(
                (
                    ExperimentAbortReason.MISSING_GROUND_TRUTH,
                    f"{sample_id} has invalid security_ground_truth="
                    f"{security_ground_truth!r}.",
                )
            )
    if problems:
        raise ExperimentAbortError(problems)
