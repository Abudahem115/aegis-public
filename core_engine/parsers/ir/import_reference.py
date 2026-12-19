"""Language-neutral immutable import reference."""

from dataclasses import dataclass

from ..foundation import SourceSpan
from .scope_ownership import ScopeOwnership


@dataclass(frozen=True, slots=True)
class ImportReference:
    """One imported module or symbol binding in source order."""

    module_path: str
    imported_name: str | None
    local_name: str | None
    scope: ScopeOwnership
    span: SourceSpan
