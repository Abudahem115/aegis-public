"""Record one confirmed human decision in its reviewer sheet."""

from pathlib import Path

from .build_review_notes import build_review_notes
from .derive_expected_behavior import derive_expected_behavior
from .review_candidate import ReviewCandidate
from .review_row_contract_error import review_row_contract_error
from .save_reviewer_sheet import save_reviewer_sheet


def record_review_decision(
    candidate: ReviewCandidate,
    source_paths: tuple[Path, ...],
    reviewer: str,
    review_date: str,
    security_truth: str,
    scope_status: str,
) -> dict[str, str]:
    """Derive metadata, validate it, and atomically update one CSV row."""

    expected_behavior = derive_expected_behavior(
        security_truth,
        scope_status,
        frozen_expected_behavior=(
            candidate.row.get("expected_aegis_behavior") or None
        ),
    )
    updated = dict(candidate.row)
    updated.update(
        {
            "adjudication_status": "APPROVED",
            "reviewer": reviewer.strip(),
            "review_date": review_date,
            "reviewer_security_ground_truth": security_truth,
            "reviewer_scope_status": scope_status,
            "reviewer_expected_behavior": expected_behavior,
            "reviewer_notes": build_review_notes(
                source_paths,
                security_truth,
                scope_status,
                expected_behavior,
            ),
        }
    )
    contract_error = review_row_contract_error(updated)
    if contract_error is not None:
        raise ValueError(f"Refusing incomplete review: {contract_error}.")
    rows = list(candidate.rows)
    if rows[candidate.row_index]["sample_id"] != updated["sample_id"]:
        raise ValueError("Reviewer sheet changed while the sample was open.")
    rows[candidate.row_index] = updated
    save_reviewer_sheet(candidate.sheet_path, tuple(rows))
    return updated
