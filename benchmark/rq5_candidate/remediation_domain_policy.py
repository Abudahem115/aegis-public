"""Immutable explicit behavior boundary for a development repair candidate."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RemediationDomainPolicy:
    """Name the exact benign domain a repair is required to preserve."""

    policy_id: str
    policy_version: str
    allowed_commands: tuple[str, ...]
    allowed_integer_expressions: tuple[tuple[str, int], ...]
