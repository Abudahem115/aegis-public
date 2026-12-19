"""Language-plugin contract without runtime IR imports."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from ..foundation import LanguageId
from .language_capabilities import LanguageCapabilities

if TYPE_CHECKING:
    from ...validation import FileSnapshot
    from ..ir import ParsedModule
    from ..linking import CallGraph, ProjectModule


class LanguagePlugin(Protocol):
    """Minimum contract implemented by every supported language."""

    language_id: LanguageId
    capabilities: LanguageCapabilities

    def parse(self, snapshot: FileSnapshot) -> ParsedModule:
        """Parse one validated immutable snapshot into normalized IR."""
        ...

    def module_id(self, relative_path: str) -> str:
        """Derive a stable module identity from an explicit import-root path."""
        ...

    def link(self, modules: tuple[ProjectModule, ...]) -> CallGraph:
        """Link parsed modules using language-specific semantics."""
        ...
