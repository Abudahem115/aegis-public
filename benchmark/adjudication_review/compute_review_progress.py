"""Compute strict completion counts across both reviewer sheets."""

from pathlib import Path

from .constants import REVIEW_SHEETS
from .load_reviewer_sheet import load_reviewer_sheet
from .review_progress import ReviewProgress
from .review_row_contract_error import review_row_contract_error


def compute_review_progress(project_root: Path) -> ReviewProgress:
    """Count only contract-complete rows as approved."""

    rows = tuple(
        row
        for _, relative_path in REVIEW_SHEETS
        for row in load_reviewer_sheet(project_root / relative_path)
    )
    approved = sum(review_row_contract_error(row) is None for row in rows)
    return ReviewProgress(
        approved=approved,
        pending=len(rows) - approved,
        total=len(rows),
    )
