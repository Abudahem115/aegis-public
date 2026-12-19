"""Verify an exclusion preserves the exact corresponding human record."""

from typing import Any


def validate_frozen_exclusion(
    sample_id: str, exclusion: dict[str, Any], row: dict[str, Any]
) -> list[str]:
    """Validate transcription only; this does not authorize an exclusion."""

    problems: list[str] = []
    for field, source in (
        ("review_id", "review_id"),
        ("recorded_security_ground_truth", "security_ground_truth"),
        ("recorded_scope_status", "scope_status"),
        ("recorded_scope_citation", "scope_citation"),
        ("blinding_attestation", "blinding_attestation"),
        ("review_status", "review_status"),
    ):
        if field not in exclusion or exclusion[field] != row.get(source):
            problems.append(f"{sample_id}: exclusion {field} differs from human record")
    if (
        not isinstance(exclusion.get("exclusion_reason"), str)
        or not exclusion["exclusion_reason"].strip()
    ):
        problems.append(f"{sample_id}: exclusion reason is missing")
    return problems
