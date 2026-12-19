"""Validate one completed human-review row without trusting proposals."""

from .constants import (
    APPROVED,
    EXPECTED_BEHAVIORS,
    SCOPE_STATUSES,
    SECURITY_GROUND_TRUTHS,
)
from .derive_expected_behavior import derive_expected_behavior
from .parse_review_date import parse_review_date


def review_row_contract_error(row: dict[str, str]) -> str | None:
    """Return why a row is incomplete or inconsistent, otherwise None."""

    if row.get("adjudication_status") != APPROVED:
        return "adjudication_status is not APPROVED"
    if not row.get("reviewer", "").strip():
        return "reviewer is blank"
    try:
        parse_review_date(row.get("review_date", ""))
    except ValueError:
        return "review_date is not YYYY-MM-DD"
    security_truth = row.get("reviewer_security_ground_truth", "")
    scope_status = row.get("reviewer_scope_status", "")
    expected_behavior = row.get("reviewer_expected_behavior", "")
    if security_truth not in SECURITY_GROUND_TRUTHS:
        return "reviewer_security_ground_truth is invalid"
    if scope_status not in SCOPE_STATUSES:
        return "reviewer_scope_status is invalid"
    if expected_behavior not in EXPECTED_BEHAVIORS:
        return "reviewer_expected_behavior is invalid"
    if expected_behavior != derive_expected_behavior(
        security_truth,
        scope_status,
        frozen_expected_behavior=(row.get("expected_aegis_behavior") or None),
    ):
        return "reviewer_expected_behavior contradicts the human decisions"
    if not row.get("reviewer_notes", "").strip():
        return "reviewer_notes is blank"
    return None
