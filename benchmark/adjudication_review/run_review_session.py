"""Run one resumable source-only terminal review session."""

from pathlib import Path

from .derive_expected_behavior import derive_expected_behavior
from .find_review_candidate import find_review_candidate
from .prompt_review_value import prompt_review_value
from .record_review_decision import record_review_decision
from .render_review_sample import render_review_sample
from .review_source_paths import review_source_paths


def run_review_session(
    project_root: Path,
    reviewer: str,
    review_date: str,
    external_root: Path | None,
    sample_id: str | None,
) -> int:
    """Prompt for only truth and scope, deriving every other review field."""

    requested_sample = sample_id
    while True:
        candidate = find_review_candidate(project_root, requested_sample)
        if candidate is None:
            print("All reviewer rows are complete. Run the finalize action next.")
            return 0
        paths = review_source_paths(project_root, candidate, external_root)
        print(render_review_sample(candidate, paths))
        security_truth = prompt_review_value(
            "Security truth",
            {"v": "vulnerable", "s": "safe"},
        )
        if security_truth is None:
            print("Review stopped; no unconfirmed decision was written.")
            return 0
        scope_status = prompt_review_value(
            "Frozen-profile scope",
            {"i": "in_scope", "o": "out_of_scope"},
        )
        if scope_status is None:
            print("Review stopped; no unconfirmed decision was written.")
            return 0
        expected_behavior = derive_expected_behavior(
            security_truth,
            scope_status,
            frozen_expected_behavior=(
                candidate.row.get("expected_aegis_behavior") or None
            ),
        )
        print(
            f"Decision: {security_truth} / {scope_status} / {expected_behavior}\n"
            f"Reviewer: {reviewer} / {review_date}"
        )
        confirmation = prompt_review_value(
            "Confirm",
            {"y": "save", "r": "redo"},
        )
        if confirmation is None:
            print("Review stopped; no unconfirmed decision was written.")
            return 0
        if confirmation == "redo":
            continue
        updated = record_review_decision(
            candidate,
            paths,
            reviewer,
            review_date,
            security_truth,
            scope_status,
        )
        print(f"Saved {updated['sample_id']} safely.\n")
        if requested_sample is not None:
            return 0
