"""Validate the source-bound sidecar, including incomplete records on resume."""

from typing import Any, cast

from benchmark.adjudication_review.parse_review_date import parse_review_date

from .constants import CSV_FIELDS, MAX_CELL_CHARS, TERMINAL_SCHEMA
from .validate_review_rows import validate_review_rows


def validate_terminal_state(packet: dict[str, Any], state: object) -> dict[str, Any]:
    if not isinstance(state, dict):
        raise ValueError("invalid terminal review state structure")
    document = cast("dict[str, Any]", state)
    if set(document) != {
        "schema_version",
        "packet_id",
        "rows",
    }:
        raise ValueError("invalid terminal review state structure")
    if (
        document["schema_version"] != TERMINAL_SCHEMA
        or document["packet_id"] != packet["packet_id"]
    ):
        raise ValueError("terminal review belongs to a different packet")
    if not isinstance(document["rows"], list):
        raise ValueError("terminal review must retain every sample")
    rows = cast("list[dict[str, str]]", document["rows"])
    if len(rows) != packet["sample_count"]:
        raise ValueError("terminal review must retain every sample")
    options = {
        "security_ground_truth": {"", "vulnerable", "safe"},
        "scope_status": {"", "in_scope", "out_of_scope"},
        "context_acceptance": {"", "accepted", "disputed"},
        "blinding_attestation": {"", "not_consulted", "prior_exposure"},
        "review_status": {"PENDING", "NEEDS_DISCUSSION", "APPROVED"},
    }
    identities = {"review_id", "source_sha256", "packet_id", "review_status"}
    for row, sample in zip(rows, packet["samples"], strict=True):
        if (
            not isinstance(row, dict)
            or set(row) != set(CSV_FIELDS)
            or any(
                not isinstance(value, str) or len(value) > MAX_CELL_CHARS
                for value in row.values()
            )
        ):
            raise ValueError("invalid terminal review row")
        if row["review_id"] != sample["review_id"]:
            raise ValueError("terminal review order or identifiers changed")
        for field, allowed in options.items():
            if row[field] not in allowed:
                raise ValueError(f"invalid terminal {field}")
        if row["review_status"] == "PENDING" and any(
            row[field] for field in CSV_FIELDS if field not in identities
        ):
            raise ValueError("pending row carries unconfirmed decisions")
        if row["review_status"] != "PENDING":
            if not row["reviewer"].strip() or not row["reviewer_notes"].strip():
                raise ValueError("recorded decision requires reviewer and notes")
            parse_review_date(row["review_date"])
            if not row["context_acceptance"] or not row["blinding_attestation"]:
                raise ValueError("recorded decision requires explicit attestations")
        citations = {
            item.strip() for item in row["scope_citation"].split(",") if item.strip()
        }
        allowed_citations = {
            item["citation_id"] for item in packet["policy_references"]
        }
        if not citations.issubset(allowed_citations):
            raise ValueError("unknown scope reference")
    result = validate_review_rows(packet, rows)
    if result["problems"]:
        raise ValueError("invalid terminal review: " + "; ".join(result["problems"]))
    result["untouched"] = sum(row["review_status"] == "PENDING" for row in rows)
    result["needs_discussion"] = sum(
        row["review_status"] == "NEEDS_DISCUSSION" for row in rows
    )
    return result
