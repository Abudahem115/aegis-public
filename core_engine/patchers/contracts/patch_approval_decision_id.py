"""Canonical identity for one immutable patch approval decision."""

import hashlib
import json


def patch_approval_decision_id(
    decision_schema_version: str,
    outcome_id: str,
    decision: str,
    reviewer_id: str,
) -> str:
    """Identify one explicit human decision on one specific patch outcome."""

    payload = json.dumps(
        {
            "reviewer_id": reviewer_id,
            "decision": decision,
            "decision_schema_version": decision_schema_version,
            "outcome_id": outcome_id,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"patch-approval:{hashlib.sha256(payload).hexdigest()}"
