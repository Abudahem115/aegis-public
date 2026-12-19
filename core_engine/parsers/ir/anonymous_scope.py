"""Immutable anonymous lexical scope."""

from dataclasses import dataclass

from ..foundation import SourceSpan
from .anonymous_scope_kind import AnonymousScopeKind
from .scope_ownership import ScopeOwnership


@dataclass(frozen=True, slots=True)
class AnonymousScope:
    """A stable file-local lambda, comprehension, or type-alias scope."""

    scope_id: str
    kind: AnonymousScopeKind
    parent_scope: ScopeOwnership
    span: SourceSpan
