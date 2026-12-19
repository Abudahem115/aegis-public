"""Retain the exact neutral binding used for an explicit value substitution."""

from dataclasses import dataclass

from ..interprocedural import CallArgumentBinding


@dataclass(frozen=True, slots=True)
class ProjectPrefixSubstitution:
    hop_id: str
    binding: CallArgumentBinding
    value_kind: str
    value: str
