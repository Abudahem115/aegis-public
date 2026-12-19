"""Validate human-supplied decisions, never infer or fill a missing judgment."""

from typing import Any

from benchmark.adjudication_review.parse_review_date import parse_review_date

from .constants import CSV_FIELDS, PACKET_SCHEMA


def validate_review_rows(
    packet: dict[str, Any], rows: list[dict[str, str]]
) -> dict[str, Any]:
    if (
        packet.get("schema_version") != PACKET_SCHEMA
        or packet.get("sample_count") != 162
        or len(packet.get("samples", ())) != 162
    ):
        raise ValueError("expected the complete 162-sample v2 review packet")
    expected = {
        sample["review_id"]: sample["source_sha256"] for sample in packet["samples"]
    }
    citations = {reference["citation_id"] for reference in packet["policy_references"]}
    if len(expected) != 162:
        raise ValueError("review packet has duplicate identifiers")
    problems: list[str] = []
    seen: set[str] = set()
    approved = 0
    pending = 0
    for row in rows:
        review_id = row.get("review_id", "")
        if set(row) != set(CSV_FIELDS) or any(
            not isinstance(value, str) for value in row.values()
        ):
            problems.append("invalid v2 row structure")
            continue
        if review_id not in expected or review_id in seen:
            problems.append(f"unknown or duplicate review_id: {review_id}")
            continue
        seen.add(review_id)
        if (
            row["source_sha256"] != expected[review_id]
            or row["packet_id"] != packet["packet_id"]
        ):
            problems.append(f"{review_id}: source or packet identity changed")
            continue
        if row["review_status"] in {"PENDING", "NEEDS_DISCUSSION"}:
            pending += 1
            continue
        if row["review_status"] != "APPROVED":
            problems.append(f"{review_id}: invalid review_status")
            continue
        errors: list[str] = []
        if row["security_ground_truth"] not in {"vulnerable", "safe"}:
            errors.append("security_ground_truth")
        if row["scope_status"] not in {"in_scope", "out_of_scope"}:
            errors.append("scope_status")
        if not row["reviewer"].strip() or not row["reviewer_notes"].strip():
            errors.append("reviewer/notes")
        try:
            parse_review_date(row["review_date"])
        except ValueError:
            errors.append("ISO review_date")
        supplied = {
            value.strip() for value in row["scope_citation"].split(",") if value.strip()
        }
        if not supplied.issubset(citations) or (
            row["scope_status"] == "out_of_scope" and not supplied
        ):
            errors.append("pre-existing scope_citation")
        if row["context_acceptance"] != "accepted":
            errors.append("context acceptance")
        if row["blinding_attestation"] != "not_consulted":
            errors.append(
                "blindness: obtain an independent reviewer or declare a revised protocol, never erase exposure"
            )
        if errors:
            problems.append(f"{review_id}: missing/invalid " + ", ".join(errors))
        else:
            approved += 1
    missing = set(expected) - seen
    if missing:
        problems.append(f"{len(missing)} review IDs are missing")
    return {
        "schema_version": "aegis.rq12-v2-review-validation/1.0.0",
        "packet_id": packet["packet_id"],
        "sample_count": len(expected),
        "approved": approved,
        "pending": pending,
        "invalid_or_missing": len(expected) - approved - pending,
        "complete": approved == len(expected) and not problems and not pending,
        "problems": problems,
        "frozen": False,
        "experiment_authorized": False,
    }
