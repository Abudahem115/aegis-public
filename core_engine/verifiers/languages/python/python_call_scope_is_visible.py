"""Visibility predicate shared by conservative Python call identity checks."""

from ....parsers import ScopeOwnershipKind


def python_call_scope_is_visible(
    scope_kind: ScopeOwnershipKind,
    definition_id: str | None,
    visible_definition_ids: frozenset[str],
) -> bool:
    """Return whether one parser fact is visible from the selected call scope."""

    return scope_kind is ScopeOwnershipKind.MODULE or (
        scope_kind is ScopeOwnershipKind.DEFINITION
        and definition_id in visible_definition_ids
    )
