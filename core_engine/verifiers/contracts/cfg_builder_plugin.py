"""Language-specific CFG builder contract without runtime import cycles."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ...parsers import LanguageId

if TYPE_CHECKING:
    from ...parsers import ProjectModule
    from ...validation import FileSnapshot
    from ..cfg import ModuleCFG


@runtime_checkable
class CFGBuilderPlugin(Protocol):
    """Minimum language operation needed by the general CFG boundary."""

    language_id: LanguageId

    def build_cfg(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
    ) -> ModuleCFG:
        """Build copied immutable CFG values from validated snapshot bytes."""
        ...
