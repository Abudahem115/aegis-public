"""Immutable conservative scope ownership."""

from dataclasses import dataclass

from .scope_ownership_kind import ScopeOwnershipKind


@dataclass(frozen=True, slots=True)
class ScopeOwnership:
    """Module, named-definition, anonymous, or explicitly deferred ownership."""

    kind: ScopeOwnershipKind
    definition_id: str | None
    scope_id: str | None = None
