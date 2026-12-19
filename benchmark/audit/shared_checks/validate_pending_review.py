"""Require the complete pending state, not two convenient fields."""

from typing import Any, cast

from .constants import PENDING_REVIEW_FIELDS


def validate_pending_review(manifest: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    for field, expected in (
        ("frozen", False),
        ("aegis_executed_against_corpus", False),
        ("labels_are_proposed_not_adjudicated", True),
    ):
        if manifest.get(field) is not expected:
            problems.append(f"pending-review lifecycle requires {field}={expected!r}")
    raw_samples = manifest.get("samples")
    if not isinstance(raw_samples, list) or not raw_samples:
        return [*problems, "pending-review draft has no valid sample list"]
    samples = cast("list[object]", raw_samples)
    if type(manifest.get("sample_count")) is not int or manifest["sample_count"] != len(
        samples
    ):
        problems.append("sample_count disagrees with the sample list")
    seen: set[str] = set()
    for raw_sample in samples:
        if not isinstance(raw_sample, dict):
            problems.append("non-object sample")
            continue
        sample = cast("dict[str, Any]", raw_sample)
        sample_id = sample.get("sample_id")
        if not isinstance(sample_id, str) or not sample_id or sample_id in seen:
            problems.append("missing, invalid or duplicate sample_id")
            continue
        seen.add(sample_id)
        if sample.get("adjudication_status") != "PENDING_HUMAN_REVIEW":
            problems.append(f"{sample_id}: adjudication_status is not pending")
        for field in PENDING_REVIEW_FIELDS:
            if field not in sample or sample[field] is not None:
                problems.append(
                    f"{sample_id}: {field} must be present and null before human review"
                )
        for field, value in sample.items():
            if (
                field.startswith("adjudicated_")
                and field not in PENDING_REVIEW_FIELDS
                and value is not None
            ):
                problems.append(f"{sample_id}: unexpected adjudication field {field}")
    return problems
