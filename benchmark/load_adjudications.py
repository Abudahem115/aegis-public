"""Read the approved human reviews into the record shape scoring expects.

Scoring reads the reviewer's columns, never the proposed ones. The proposal
was written by whoever authored the sample; treating it as ground truth
would score the engine against its own author's expectations.
"""

from pathlib import Path
from typing import Any

from .adjudication_review.constants import REVIEW_SHEETS
from .adjudication_review.load_reviewer_sheet import load_reviewer_sheet


def load_adjudications(project_root: Path) -> dict[str, dict[str, Any]]:
    """Return {sample_id: adjudication record} across every reviewer sheet."""

    adjudications: dict[str, dict[str, Any]] = {}
    for _, relative_path in REVIEW_SHEETS:
        for row in load_reviewer_sheet(project_root / relative_path):
            sample_id = row["sample_id"]
            if sample_id in adjudications:
                raise ValueError(
                    f"{sample_id} is reviewed on more than one sheet."
                )
            adjudications[sample_id] = {
                "adjudication_status": row["adjudication_status"],
                "reviewer": row["reviewer"],
                "review_date": row["review_date"],
                "scope_status": row["reviewer_scope_status"],
                "security_ground_truth": row["reviewer_security_ground_truth"],
            }
    return adjudications
