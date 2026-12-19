"""Check transcription, not whether a human judgement is substantively correct."""

from datetime import date
from typing import Any


def validate_frozen_review_row(
    sample: dict[str, Any], row: dict[str, Any], *, excluded: bool
) -> list[str]:
    """Compare every frozen decision/control field to the recorded row."""

    sample_id = sample["sample_id"]
    problems: list[str] = []
    for field in (
        "reviewer",
        "review_date",
        "reviewer_notes",
        "scope_citation",
        "security_ground_truth",
        "scope_status",
        "review_status",
        "blinding_attestation",
        "context_acceptance",
        "packet_id",
        "source_sha256",
    ):
        if not isinstance(row.get(field), str):
            problems.append(f"{sample_id}: human row has missing/invalid {field}")
    if problems:
        return problems
    if not row["reviewer"].strip() or not row["reviewer_notes"].strip():
        problems.append(f"{sample_id}: attribution and human notes must be nonempty")
    try:
        if date.fromisoformat(row["review_date"]).isoformat() != row["review_date"]:
            raise ValueError("noncanonical review date")
    except ValueError:
        problems.append(f"{sample_id}: invalid human review date")
    truth, scope = row["security_ground_truth"], row["scope_status"]
    if truth not in ("vulnerable", "safe") or scope not in ("in_scope", "out_of_scope"):
        problems.append(f"{sample_id}: invalid recorded security or scope decision")
    if scope == "out_of_scope" and not row["scope_citation"].strip():
        problems.append(f"{sample_id}: out-of-scope record has no citation")
    if row["context_acceptance"] not in ("accepted", "disputed"):
        problems.append(f"{sample_id}: invalid recorded context acceptance")
    if excluded:
        if row["review_status"] != "NEEDS_DISCUSSION":
            problems.append(f"{sample_id}: excluded human row is not NEEDS_DISCUSSION")
        if row["blinding_attestation"] != "prior_exposure":
            problems.append(f"{sample_id}: excluded row lacks its recorded exposure")
    elif (
        row["review_status"] != "APPROVED"
        or row["context_acceptance"] != "accepted"
        or row["blinding_attestation"] != "not_consulted"
    ):
        problems.append(
            f"{sample_id}: scored row does not transcribe an approved record"
        )
    # These are the recorded attestations, not proof that the review was blind.
    expected_behavior = (
        "inconclusive"
        if scope == "out_of_scope"
        else "findings_detected"
        if truth == "vulnerable"
        else "no_findings_detected"
    )
    expected: dict[str, Any] = {
        "adjudication_status": "EXCLUDED_FROM_SCORING" if excluded else "APPROVED",
        "adjudicated_security_ground_truth": truth,
        "adjudicated_scope_status": scope,
        "adjudicated_expected_behavior": expected_behavior,
        "adjudicated_by": row["reviewer"],
        "adjudicated_date": row["review_date"],
        "reviewer_notes": row["reviewer_notes"],
        "scope_citation": row["scope_citation"] or None,
        "blinding_attestation": row["blinding_attestation"],
        "review_id": row["review_id"],
    }
    for field, value in expected.items():
        if field not in sample or sample[field] != value:
            problems.append(f"{sample_id}: {field} does not match the human record")
    if sample.get("scored") is not (not excluded):
        problems.append(f"{sample_id}: scored must match exact exclusion membership")
    for field in sample:
        if field.startswith("adjudicated_") and field not in expected:
            problems.append(f"{sample_id}: unexpected adjudication field {field}")
    return problems
