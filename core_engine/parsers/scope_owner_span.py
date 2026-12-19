"""Resolve one validated scope owner to its containing source span."""

from collections.abc import Mapping

from .foundation import SourceSpan
from .ir import ScopeOwnership, ScopeOwnershipKind


def scope_owner_span(
    scope: object,
    module_span: SourceSpan,
    definition_spans: Mapping[str, SourceSpan],
    anonymous_scope_spans: Mapping[str, SourceSpan],
) -> SourceSpan | None:
    """Return the concrete owner span, or None for an invalid scope shape."""

    if not isinstance(scope, ScopeOwnership) or not isinstance(
        scope.kind,
        ScopeOwnershipKind,
    ):
        return None
    if scope.kind in {ScopeOwnershipKind.MODULE, ScopeOwnershipKind.DEFERRED}:
        if scope.definition_id is not None or scope.scope_id is not None:
            return None
        return module_span
    if scope.kind is ScopeOwnershipKind.DEFINITION:
        if scope.definition_id is None or scope.scope_id is not None:
            return None
        return definition_spans.get(scope.definition_id)
    if scope.kind is ScopeOwnershipKind.ANONYMOUS:
        if scope.definition_id is not None or scope.scope_id is None:
            return None
        return anonymous_scope_spans.get(scope.scope_id)
    return None
