"""Immutable version-qualified reference to one verifier rule."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RuleReference:
    """Address one exact rule version; floating versions are forbidden."""

    rule_id: str
    rule_version: str
