"""Deterministic ordering for path predicates."""

from .path_predicate import PathPredicate


def path_predicate_order_key(value: PathPredicate) -> str:
    """Order predicates by their content-derived stable identity."""

    return value.predicate_id
