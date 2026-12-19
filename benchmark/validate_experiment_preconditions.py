"""Refuse a scored experiment unless every precondition holds.

Every violation is collected before raising. Reporting only the first would
invite fixing it, rerunning, and meeting the next one separately, which turns
a single blocking gate into a sequence of negotiable ones.
"""

import hashlib
from pathlib import Path
from typing import Any, cast

from .experiment_abort_error import ExperimentAbortError
from .failure_reasons import ExperimentAbortReason

APPROVED = "APPROVED"
EXCLUDED_FROM_SCORING = "EXCLUDED_FROM_SCORING"


def validate_experiment_preconditions(
    manifest: dict[str, Any],
    *,
    dataset_root: Path,
) -> None:
    """Raise ExperimentAbortError listing every condition that fails."""

    problems: list[tuple[ExperimentAbortReason, str]] = []

    if not manifest.get("frozen"):
        problems.append(
            (
                ExperimentAbortReason.MANIFEST_NOT_FROZEN,
                f"Manifest {manifest.get('manifest_id')} is not frozen.",
            )
        )

    samples = cast("list[dict[str, Any]]", manifest.get("samples") or [])
    declared = manifest.get("sample_count")
    if declared != len(samples):
        problems.append(
            (
                ExperimentAbortReason.MANIFEST_SAMPLE_COUNT_MISMATCH,
                f"Declared {declared}, found {len(samples)}.",
            )
        )

    # A sample may be executed without being scored, but only when a declared
    # amendment says so. Without that amendment the old rule stands: anything
    # not approved aborts the experiment rather than being quietly carried.
    amendment = manifest.get("exclusion_amendment")
    for sample in samples:
        sample_id = str(sample.get("sample_id"))
        declared_excluded = (
            sample.get("adjudication_status") == EXCLUDED_FROM_SCORING
            and sample.get("scored") is False
            and bool(amendment)
        )
        if sample.get("adjudication_status") != APPROVED and not declared_excluded:
            problems.append(
                (
                    ExperimentAbortReason.ADJUDICATION_NOT_APPROVED,
                    f"{sample_id} is {sample.get('adjudication_status')}.",
                )
            )
        if not sample.get("adjudicated_by") and not sample.get("reviewer"):
            problems.append(
                (
                    ExperimentAbortReason.MISSING_REVIEWER,
                    f"{sample_id} names no reviewer.",
                )
            )
        if not sample.get("adjudicated_date") and not sample.get("review_date"):
            problems.append(
                (
                    ExperimentAbortReason.MISSING_REVIEW_DATE,
                    f"{sample_id} records no review date.",
                )
            )
        problems.extend(_integrity_problems(sample, sample_id, dataset_root))

    if problems:
        raise ExperimentAbortError(problems)


def _integrity_problems(
    sample: dict[str, Any], sample_id: str, dataset_root: Path
) -> list[tuple[ExperimentAbortReason, str]]:
    """Compare every recorded digest against the bytes on disk."""

    found: list[tuple[ExperimentAbortReason, str]] = []
    sample_root = dataset_root / sample_id
    entries = cast("list[dict[str, Any]]", sample.get("files") or [])
    for entry in entries:
        relative = str(entry.get("path"))
        recorded = str(entry.get("sha256"))
        if len(recorded) != 64 or any(
            value not in "0123456789abcdef" for value in recorded
        ):
            found.append(
                (
                    ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
                    f"{sample_id}/{relative} has no valid recorded SHA-256.",
                )
            )
            continue
        try:
            resolved_root = sample_root.resolve(strict=True)
            unresolved_path = sample_root / relative
            source_is_symlink = unresolved_path.is_symlink()
            path = unresolved_path.resolve(strict=True)
            if (
                Path(relative).is_absolute()
                or not path.is_relative_to(resolved_root)
                or source_is_symlink
                or not path.is_file()
            ):
                raise OSError("source path escapes or is not a regular file")
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            found.append(
                (
                    ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
                    f"{sample_id}/{relative} is unreadable.",
                )
            )
            continue
        if actual != recorded:
            found.append(
                (
                    ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
                    f"{sample_id}/{relative} digest changed since freezing.",
                )
            )
    if entries:
        return found

    recorded_source = sample.get("source_sha256")
    if not isinstance(recorded_source, str) or (
        len(recorded_source) != 64
        or any(value not in "0123456789abcdef" for value in recorded_source)
    ):
        found.append(
            (
                ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
                f"{sample_id} declares neither files nor a valid source_sha256.",
            )
        )
        return found
    try:
        resolved_root = sample_root.resolve(strict=True)
        candidates = sorted(
            path
            for path in resolved_root.rglob("*")
            if path.is_file() and not path.is_symlink()
        )
    except OSError:
        candidates = []
    if len(candidates) != 1:
        found.append(
            (
                ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
                f"{sample_id} must materialize exactly one external source file; "
                f"found {len(candidates)}.",
            )
        )
        return found
    try:
        actual_source = hashlib.sha256(candidates[0].read_bytes()).hexdigest()
    except OSError:
        found.append(
            (
                ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
                f"{sample_id}/{candidates[0].name} is unreadable.",
            )
        )
        return found
    if actual_source != recorded_source:
        found.append(
            (
                ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
                f"{sample_id}/{candidates[0].name} digest changed since freezing.",
            )
        )
    return found
