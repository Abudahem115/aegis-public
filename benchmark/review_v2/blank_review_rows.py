"""Only identity fields and PENDING are prefilled; all human values are blank."""

from typing import Any

from .constants import CSV_FIELDS


def blank_review_rows(packet: dict[str, Any]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for sample in packet["samples"]:
        row = dict.fromkeys(CSV_FIELDS, "")
        row.update(
            review_id=sample["review_id"],
            source_sha256=sample["source_sha256"],
            packet_id=packet["packet_id"],
            review_status="PENDING",
        )
        rows.append(row)
    return rows
