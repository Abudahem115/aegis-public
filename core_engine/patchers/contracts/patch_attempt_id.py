"""Canonical identity for one immutable patch attempt."""

import hashlib
import json


def patch_attempt_id(
    attempt_schema_version: str,
    proposal_id: str,
    patched_source_sha256: str,
    attempt_number: int,
    outcome: str,
    reverification_result_id: str,
) -> str:
    """Identify one attempt from its proposal, ordinal, and owned verification result."""

    payload = json.dumps(
        {
            "attempt_number": attempt_number,
            "attempt_schema_version": attempt_schema_version,
            "outcome": outcome,
            "patched_source_sha256": patched_source_sha256,
            "proposal_id": proposal_id,
            "reverification_result_id": reverification_result_id,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"patch-attempt:{hashlib.sha256(payload).hexdigest()}"
