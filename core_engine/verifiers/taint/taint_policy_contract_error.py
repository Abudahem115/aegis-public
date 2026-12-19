"""Fail-closed validation for one taint policy."""

from .constants import TAINT_POLICY_SCHEMA_VERSION
from .limits import (
    MAX_CALL_TARGET_PART_LENGTH,
    MAX_CALL_TARGET_PARTS,
    MAX_CALL_TARGETS_PER_POLICY_ROLE,
    MAX_POLICY_ID_LENGTH,
    MAX_POLICY_VERSION_LENGTH,
)
from .taint_policy import TaintPolicy


def taint_policy_contract_error(policy: object) -> str | None:
    """Return the first malformed or unbounded taint-policy property."""

    if not isinstance(policy, TaintPolicy):
        return f"Expected TaintPolicy, got {type(policy).__name__}."
    if (
        policy.policy_schema_version != TAINT_POLICY_SCHEMA_VERSION
        or not isinstance(policy.policy_id, str)
        or not policy.policy_id
        or "\x00" in policy.policy_id
        or len(policy.policy_id) > MAX_POLICY_ID_LENGTH
        or not isinstance(policy.policy_version, str)
        or not policy.policy_version
        or "\x00" in policy.policy_version
        or len(policy.policy_version) > MAX_POLICY_VERSION_LENGTH
    ):
        return "Taint policy identity or schema version is malformed."
    for role, targets in (
        ("source", policy.source_call_targets),
        ("sink", policy.sink_call_targets),
    ):
        if (
            not isinstance(targets, tuple)
            or not targets
            or len(targets) > MAX_CALL_TARGETS_PER_POLICY_ROLE
        ):
            return f"Taint {role} targets must be a non-empty bounded tuple."
        for target in targets:
            if (
                not isinstance(target, tuple)
                or not target
                or len(target) > MAX_CALL_TARGET_PARTS
                or any(
                    not isinstance(part, str)
                    or not part
                    or "\x00" in part
                    or len(part) > MAX_CALL_TARGET_PART_LENGTH
                    for part in target
                )
            ):
                return f"Taint {role} target path is malformed or unbounded."
        if targets != tuple(sorted(targets)) or len(targets) != len(set(targets)):
            return f"Taint {role} targets must be unique and ordered."
    return None
