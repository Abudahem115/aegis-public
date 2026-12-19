"""Translate complete human v2 rows into the analysis-facing record shape."""

from typing import Any

from .review_v2_rows_by_sample import review_v2_rows_by_sample
from .validate_terminal_state import validate_terminal_state


def adjudications_from_review_v2(
    packet: dict[str, Any],
    key: dict[str, Any],
    state: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Return sample-keyed human decisions without consulting proposals."""

    result = validate_terminal_state(packet, state)
    if not result["complete"]:
        raise ValueError("v2 human review is not complete")
    adjudications: dict[str, dict[str, Any]] = {}
    for sample_id, row in review_v2_rows_by_sample(packet, key, state).items():
        reference_ids = tuple(
            sorted(
                {
                    item.strip()
                    for item in row["scope_citation"].split(",")
                    if item.strip()
                }
            )
        )
        if row["scope_status"] == "in_scope" and reference_ids:
            raise ValueError("in-scope v2 decision must not carry exclusion references")
        adjudications[sample_id] = {
            "adjudication_status": row["review_status"],
            "reviewer": row["reviewer"],
            "review_date": row["review_date"],
            "security_ground_truth": row["security_ground_truth"],
            "scope_status": row["scope_status"],
            "policy_reference_ids": reference_ids,
        }
    return dict(sorted(adjudications.items()))
