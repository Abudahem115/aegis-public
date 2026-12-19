"""Immutable relation from one use to one possible reaching definition."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ReachingDefinition:
    """Link a use to a same-name definition that may reach it."""

    use_id: str
    definition_id: str
