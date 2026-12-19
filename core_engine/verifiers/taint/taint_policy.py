"""Immutable language-neutral source/sink policy."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TaintPolicy:
    """Exact static call paths for one versioned, caller-supplied policy."""

    policy_schema_version: str
    policy_id: str
    policy_version: str
    source_call_targets: tuple[tuple[str, ...], ...]
    sink_call_targets: tuple[tuple[str, ...], ...]
