"""Load one reviewer CSV under a strict closed schema."""

import csv
from pathlib import Path

from .constants import REVIEW_FIELDNAMES


def load_reviewer_sheet(path: Path) -> tuple[dict[str, str], ...]:
    """Return validated rows without normalizing Excel-modified values."""

    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if tuple(reader.fieldnames or ()) != REVIEW_FIELDNAMES:
            raise ValueError(f"Unexpected reviewer-sheet columns in {path}.")
        rows = tuple(dict(row) for row in reader)
    sample_ids = [row.get("sample_id", "") for row in rows]
    if not rows or any(not sample_id for sample_id in sample_ids):
        raise ValueError(f"Reviewer sheet is empty or has a blank sample id: {path}.")
    if len(sample_ids) != len(set(sample_ids)):
        raise ValueError(f"Reviewer sheet contains duplicate sample ids: {path}.")
    return rows
