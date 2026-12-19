"""Carry the human review into the manifest and close it, or refuse.

This is the one authorized lifecycle change: a corpus that was pending human
review becomes a frozen corpus with the reviewer's judgements recorded. It is
mechanical transcription, not judgement. Every value written here is copied
from the reviewer's own record; nothing is inferred, defaulted or repaired,
and a row that does not transcribe cleanly aborts the freeze instead of being
skipped.

The excluded samples keep their recorded judgement verbatim and are marked
excluded with the declared reason. Their labels are not blanked, because
erasing a decision would hide the exposure the exclusion exists to disclose.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

MANIFEST_PATH = "docs/benchmarks/rq12-v2-manifest.json"
EXCLUSIONS_PATH = "docs/benchmarks/rq12-v2-exclusions.json"
REVIEW_STATE_PATH = "outputs/rq12-v2-review-20260903/terminal.review.json"
CURATOR_KEY_PATH = "outputs/rq12-v2-review-20260903/curator-key.DO-NOT-REVIEW.json"

APPROVED = "APPROVED"
EXCLUDED = "EXCLUDED_FROM_SCORING"


class FreezeRefused(Exception):
    """Raised when the corpus cannot be frozen exactly as reviewed."""


def _read(root: Path, relative: str) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(
        (root / relative).read_text(encoding="utf-8")
    )
    return payload


def freeze_v2_corpus(root: Path) -> dict[str, Any]:
    """Return the frozen manifest built from the human record."""

    manifest = _read(root, MANIFEST_PATH)
    exclusions = _read(root, EXCLUSIONS_PATH)
    state = _read(root, REVIEW_STATE_PATH)
    key = _read(root, CURATOR_KEY_PATH)

    if manifest["frozen"]:
        raise FreezeRefused("the manifest is already frozen")
    if manifest["aegis_executed_against_corpus"]:
        raise FreezeRefused(
            "AEGis has been run against this corpus; labels must be frozen "
            "before the engine sees the samples"
        )

    recorded = hashlib.sha256(
        (root / REVIEW_STATE_PATH).read_bytes()
    ).hexdigest()
    if recorded != exclusions["review_state"]["sha256"]:
        raise FreezeRefused(
            "the review state has changed since the exclusions were declared; "
            "re-declare the amendment against the current state before freezing"
        )

    by_sample = {
        entry["sample_id"]: entry["review_id"] for entry in key["entries"]
    }
    rows = {row["review_id"]: row for row in state["rows"]}
    excluded_ids = {item["sample_id"] for item in exclusions["excluded"]}
    if len(excluded_ids) != exclusions["excluded_sample_count"]:
        raise FreezeRefused("the exclusion record repeats a sample")

    scored = 0
    for sample in manifest["samples"]:
        sample_id = sample["sample_id"]
        review_id = by_sample.get(sample_id)
        if review_id is None or review_id not in rows:
            raise FreezeRefused(f"{sample_id} has no human review row")
        row = rows[review_id]
        is_excluded = sample_id in excluded_ids
        if not is_excluded and row["review_status"] != APPROVED:
            raise FreezeRefused(
                f"{sample_id} is {row['review_status']} but is not declared "
                "excluded; an incomplete review is an abort, not a subset"
            )
        if is_excluded and row["review_status"] == APPROVED:
            raise FreezeRefused(
                f"{sample_id} is declared excluded but is recorded APPROVED; "
                "the exclusion record and the review disagree"
            )
        if not row["security_ground_truth"] or not row["scope_status"]:
            raise FreezeRefused(f"{sample_id} has an incomplete judgement")
        sample.update(
            {
                "adjudication_status": EXCLUDED if is_excluded else APPROVED,
                "adjudicated_security_ground_truth": row["security_ground_truth"],
                "adjudicated_scope_status": row["scope_status"],
                "adjudicated_expected_behavior": _expected_behavior(row),
                "adjudicated_by": row["reviewer"],
                "adjudicated_date": row["review_date"],
                "reviewer_notes": row["reviewer_notes"],
                "scope_citation": row["scope_citation"] or None,
                "blinding_attestation": row["blinding_attestation"],
                "scored": not is_excluded,
                "review_id": review_id,
            }
        )
        scored += int(not is_excluded)

    if scored != exclusions["scored_sample_count"]:
        raise FreezeRefused(
            f"{scored} samples would be scored but the amendment declares "
            f"{exclusions['scored_sample_count']}"
        )

    manifest.update(
        {
            "frozen": True,
            "labels_are_proposed_not_adjudicated": False,
            "frozen_date": exclusions["declared_date"],
            "scored_sample_count": scored,
            "excluded_sample_count": len(excluded_ids),
            "exclusion_amendment": exclusions["amendment_id"],
            "review_state_sha256": recorded,
            "exclusion_amendment_sha256": hashlib.sha256(
                (root / EXCLUSIONS_PATH).read_bytes()
            ).hexdigest(),
        }
    )
    return manifest


def _expected_behavior(row: dict[str, Any]) -> str:
    """Derive expected behaviour from the reviewer's own two axes.

    This is not a third judgement. A sample the reviewer placed outside the
    modeled scope must abstain; inside it, the expectation follows directly
    from the security truth they recorded.
    """

    if row["scope_status"] == "out_of_scope":
        return "inconclusive"
    return (
        "findings_detected"
        if row["security_ground_truth"] == "vulnerable"
        else "no_findings_detected"
    )
