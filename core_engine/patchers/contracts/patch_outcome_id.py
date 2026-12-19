"""Canonical identity for one immutable patch outcome."""

import hashlib
import json


def patch_outcome_id(
    outcome_schema_version: str,
    finding_id: str,
    proposal_id: str,
    attempt_ids: tuple[str, ...],
    state: str,
) -> str:
    """Identify one outcome from its finding, proposal, and ordered attempts."""

    payload = json.dumps(
        {
            "attempt_ids": list(attempt_ids),
            "finding_id": finding_id,
            "outcome_schema_version": outcome_schema_version,
            "proposal_id": proposal_id,
            "state": state,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"patch-outcome:{hashlib.sha256(payload).hexdigest()}"
