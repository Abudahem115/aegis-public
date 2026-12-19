"""Bind a scored sample identifier to exactly one immutable project root."""

from pathlib import Path
from typing import Any, cast

from .experiment_abort_error import ExperimentAbortError
from .failure_reasons import ExperimentAbortReason


def validate_sample_identity(
    sample_id: str,
    sample_root: Path,
    manifest: dict[str, Any],
    *,
    dataset_root: Path,
) -> None:
    """Refuse an absent, duplicated, escaped, or substituted sample project."""

    problems: list[tuple[ExperimentAbortReason, str]] = []
    if (
        not sample_id
        or sample_id in {".", ".."}
        or Path(sample_id).name != sample_id
    ):
        problems.append(
            (
                ExperimentAbortReason.SAMPLE_IDENTITY_MISMATCH,
                f"{sample_id!r} is not a safe single-segment sample id.",
            )
        )
    samples = cast("list[dict[str, Any]]", manifest.get("samples") or [])
    matches = [sample for sample in samples if sample.get("sample_id") == sample_id]
    if len(matches) != 1:
        problems.append(
            (
                ExperimentAbortReason.SAMPLE_IDENTITY_MISMATCH,
                f"{sample_id!r} occurs {len(matches)} times in the manifest.",
            )
        )

    try:
        resolved_dataset = dataset_root.resolve(strict=True)
        expected = (dataset_root / sample_id).resolve(strict=True)
        observed = sample_root.resolve(strict=True)
    except OSError as error:
        problems.append(
            (
                ExperimentAbortReason.SAMPLE_IDENTITY_MISMATCH,
                f"{sample_id!r} has no readable project root: {error}.",
            )
        )
    else:
        if (
            expected != observed
            or not observed.is_dir()
            or not observed.is_relative_to(resolved_dataset)
        ):
            problems.append(
                (
                    ExperimentAbortReason.SAMPLE_IDENTITY_MISMATCH,
                    f"{sample_id!r} must resolve to {expected}, found {observed}.",
                )
            )

    if problems:
        raise ExperimentAbortError(problems)
