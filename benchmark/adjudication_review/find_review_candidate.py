"""Find one exact or next incomplete adjudication row."""

from pathlib import Path

from .constants import REVIEW_SHEETS
from .load_reviewer_sheet import load_reviewer_sheet
from .review_candidate import ReviewCandidate
from .review_row_contract_error import review_row_contract_error


def find_review_candidate(
    project_root: Path,
    sample_id: str | None = None,
) -> ReviewCandidate | None:
    """Return one candidate while preserving deterministic sheet and row order."""

    found_requested = False
    for origin, relative_path in REVIEW_SHEETS:
        sheet_path = project_root / relative_path
        rows = load_reviewer_sheet(sheet_path)
        for row_index, row in enumerate(rows):
            if sample_id is not None:
                if row["sample_id"] != sample_id:
                    continue
                found_requested = True
            elif review_row_contract_error(row) is None:
                continue
            return ReviewCandidate(
                origin=origin,
                sheet_path=sheet_path,
                row_index=row_index,
                rows=rows,
                row=row,
            )
    if sample_id is not None and not found_requested:
        raise ValueError(f"Unknown sample id: {sample_id}.")
    return None
