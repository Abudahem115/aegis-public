"""Copied Boolean requirement in one finding witness path."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FindingPathLiteral:
    """Preserve a CFG predicate requirement without solver-native values."""

    cfg_node_id: str
    predicate_id: str
    expected_value: bool
