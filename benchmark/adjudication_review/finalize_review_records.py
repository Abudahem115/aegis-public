"""Synchronize complete human reviews into the packet and manifests."""

import json
from copy import deepcopy
from pathlib import Path
from typing import Any, cast

from .constants import (
    ADJUDICATION_PACKET_PATH,
    EXPECTED_REVIEW_COUNTS,
    MANIFEST_PATHS,
    REVIEW_SHEETS,
)
from .load_reviewer_sheet import load_reviewer_sheet
from .review_row_contract_error import review_row_contract_error
from .write_json_file import write_json_file


def finalize_review_records(project_root: Path) -> int:
    """Synchronize all 182 rows while deliberately leaving manifests unfrozen."""

    sheet_rows: dict[str, tuple[dict[str, str], ...]] = {}
    for origin, relative_path in REVIEW_SHEETS:
        loaded = load_reviewer_sheet(project_root / relative_path)
        if len(loaded) != EXPECTED_REVIEW_COUNTS[origin]:
            raise ValueError(
                f"Refusing finalization: {origin} sheet has {len(loaded)} rows; "
                f"expected {EXPECTED_REVIEW_COUNTS[origin]}."
            )
        sheet_rows[origin] = loaded
    rows = tuple(row for loaded in sheet_rows.values() for row in loaded)
    incomplete = {
        row["sample_id"]: review_row_contract_error(row)
        for row in rows
        if review_row_contract_error(row) is not None
    }
    if incomplete:
        first_id = sorted(incomplete)[0]
        raise ValueError(
            f"Refusing finalization: {len(incomplete)} review(s) remain incomplete; "
            f"first is {first_id}: {incomplete[first_id]}."
        )
    reviews = {row["sample_id"]: row for row in rows}
    if len(reviews) != len(rows):
        raise ValueError("Reviewer sheets contain duplicate sample ids.")

    packet_path = project_root / ADJUDICATION_PACKET_PATH
    packet = cast(
        "dict[str, Any]", json.loads(packet_path.read_text(encoding="utf-8"))
    )
    updated_packet = deepcopy(packet)
    packet_rows = (
        cast("list[dict[str, Any]]", updated_packet["synthetic_samples"])
        + cast("list[dict[str, Any]]", updated_packet["external_samples"])
    )
    packet_ids = {str(row.get("sample_id")) for row in packet_rows}

    manifests: dict[str, tuple[Path, dict[str, Any]]] = {}
    manifest_ids: set[str] = set()
    for origin, relative_path in MANIFEST_PATHS.items():
        path = project_root / relative_path
        manifest = cast(
            "dict[str, Any]", json.loads(path.read_text(encoding="utf-8"))
        )
        updated_manifest = deepcopy(manifest)
        manifests[origin] = (path, updated_manifest)
        for sample in cast("list[dict[str, Any]]", updated_manifest["samples"]):
            manifest_ids.add(str(sample.get("sample_id")))

    if set(reviews) != packet_ids or set(reviews) != manifest_ids:
        raise ValueError("Reviewer, packet, and manifest sample sets differ.")

    for row in packet_rows:
        review = reviews[str(row["sample_id"])]
        row.update(
            {
                "adjudication_status": "APPROVED",
                "reviewer": review["reviewer"],
                "review_date": review["review_date"],
                "reviewer_security_ground_truth": review[
                    "reviewer_security_ground_truth"
                ],
                "reviewer_scope_status": review["reviewer_scope_status"],
                "reviewer_expected_behavior": review[
                    "reviewer_expected_behavior"
                ],
                "reviewer_notes": review["reviewer_notes"],
            }
        )

    for _, manifest in manifests.values():
        manifest["frozen"] = False
        if "labels_are_proposed_not_adjudicated" in manifest:
            manifest["labels_are_proposed_not_adjudicated"] = False
        for sample in cast("list[dict[str, Any]]", manifest["samples"]):
            review = reviews[str(sample["sample_id"])]
            scope_status = review["reviewer_scope_status"]
            sample.update(
                {
                    "adjudication_status": "APPROVED",
                    "adjudicated_by": review["reviewer"],
                    "adjudicated_date": review["review_date"],
                    "adjudicated_label": (
                        "out_of_scope"
                        if scope_status == "out_of_scope"
                        else review["reviewer_security_ground_truth"]
                    ),
                }
            )

    write_json_file(packet_path, updated_packet)
    for path, manifest in manifests.values():
        write_json_file(path, manifest)
    return len(rows)
