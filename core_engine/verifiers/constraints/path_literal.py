"""Immutable truth requirement for one CFG condition transfer."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PathLiteral:
    """Require one predicate value at one copied CFG condition node."""

    cfg_node_id: str
    predicate_id: str
    expected_value: bool
