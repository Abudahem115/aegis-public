"""Build a declared non-blind pilot registration without changing human rows."""

import hashlib
from typing import Any

from .canonical_bytes import canonical_bytes
from .review_v2_rows_by_sample import review_v2_rows_by_sample
from .validate_terminal_state import validate_terminal_state


def adjudications_from_exposed_review_v2(
    packet: dict[str, Any],
    key: dict[str, Any],
    state: dict[str, Any],
    excluded_review_ids: tuple[str, ...],
    global_exposure_reason: str,
) -> dict[str, Any]:
    """Return an explicit expert-pilot registration and fail closed on omissions."""

    validation = validate_terminal_state(packet, state)
    if not isinstance(global_exposure_reason, str) or len(
        global_exposure_reason.strip()
    ) < 20:
        raise ValueError("non-blind pilot requires a substantive exposure declaration")
    if (
        not isinstance(excluded_review_ids, tuple)
        or any(not isinstance(item, str) or not item for item in excluded_review_ids)
        or len(set(excluded_review_ids)) != len(excluded_review_ids)
    ):
        raise ValueError("excluded review ids must be a unique non-empty string tuple")

    rows_by_sample = review_v2_rows_by_sample(packet, key, state)
    excluded = set(excluded_review_ids)
    actual_nonapproved = {
        row["review_id"]
        for row in rows_by_sample.values()
        if row["review_status"] != "APPROVED"
    }
    if excluded != actual_nonapproved:
        raise ValueError("declared exclusions must equal every non-approved review row")

    adjudications: dict[str, dict[str, Any]] = {}
    exclusions: list[dict[str, str]] = []
    for sample_id, row in rows_by_sample.items():
        review_id = row["review_id"]
        reference_ids = tuple(
            sorted(
                item.strip()
                for item in row["scope_citation"].split(",")
                if item.strip()
            )
        )
        if review_id in excluded:
            if (
                row["review_status"] != "NEEDS_DISCUSSION"
                or row["blinding_attestation"] != "prior_exposure"
                or not row["reviewer"].strip()
                or not row["review_date"].strip()
            ):
                raise ValueError("excluded review row lacks retained exposure evidence")
            exclusions.append(
                {
                    "review_id": review_id,
                    "sample_id": sample_id,
                    "reason": "prior_exposure_and_not_independently_approved",
                }
            )
            continue
        if (
            row["review_status"] != "APPROVED"
            or row["security_ground_truth"] not in {"vulnerable", "safe"}
            or row["scope_status"] not in {"in_scope", "out_of_scope"}
            or not row["reviewer"].strip()
            or not row["review_date"].strip()
            or (row["scope_status"] == "out_of_scope" and not reference_ids)
            or (row["scope_status"] == "in_scope" and reference_ids)
        ):
            raise ValueError("included review row is incomplete or inconsistent")
        adjudications[sample_id] = {
            "adjudication_status": row["review_status"],
            "reviewer": row["reviewer"],
            "review_date": row["review_date"],
            "security_ground_truth": row["security_ground_truth"],
            "scope_status": row["scope_status"],
            "policy_reference_ids": reference_ids,
        }
    if len(adjudications) + len(exclusions) != validation["sample_count"]:
        raise ValueError("non-blind pilot registration lost review rows")
    return {
        "schema_version": "aegis.rq12-v2-exposed-expert-registration/1.0.0",
        "review_mode": "NON_BLIND_EXPERT_PILOT",
        "independent_blind_review": False,
        "global_exposure_reason": global_exposure_reason.strip(),
        "terminal_state_payload_sha256": hashlib.sha256(
            canonical_bytes(state)
        ).hexdigest(),
        "source_sample_count": validation["sample_count"],
        "included_sample_count": len(adjudications),
        "excluded_sample_count": len(exclusions),
        "adjudications": dict(sorted(adjudications.items())),
        "exclusions": sorted(exclusions, key=lambda item: item["review_id"]),
        "claim_boundary": (
            "Expert-annotated non-blind pilot only; it cannot support an "
            "independent or blinded-review claim."
        ),
        "frozen": False,
        "experiment_authorized": False,
    }
