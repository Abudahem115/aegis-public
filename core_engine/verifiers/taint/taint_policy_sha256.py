"""Canonical content identity for one validated taint policy."""

import hashlib
import json

from .taint_policy import TaintPolicy
from .validate_taint_policy import validate_taint_policy


def taint_policy_sha256(policy: TaintPolicy) -> str:
    """Hash canonical UTF-8 JSON for the exact policy semantics."""

    validate_taint_policy(policy)
    payload = {
        "policy_schema_version": policy.policy_schema_version,
        "policy_id": policy.policy_id,
        "policy_version": policy.policy_version,
        "source_call_targets": policy.source_call_targets,
        "sink_call_targets": policy.sink_call_targets,
    }
    canonical = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()
