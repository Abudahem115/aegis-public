"""Non-security structural facts about one nominated target in a draft."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TargetFacts:
    canonical_name: str
    line: int
    enclosing_function: str | None
    source_scopes: tuple[str, ...]
    flow_topology: str
