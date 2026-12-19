"""Immutable Boolean predicate in the path-constraint IR."""

from dataclasses import dataclass

from .path_predicate_kind import PathPredicateKind


@dataclass(frozen=True, slots=True)
class PathPredicate:
    """One canonical symbol or constant with copied definition evidence."""

    predicate_id: str
    kind: PathPredicateKind
    definition_ids: tuple[str, ...]
    constant_value: bool | None
