"""Language-specific data-flow builder contract without import cycles."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ...parsers import LanguageId

if TYPE_CHECKING:
    from ...parsers import ProjectModule
    from ...validation import FileSnapshot
    from ..cfg import ModuleCFG
    from ..data_flow import ModuleDataFlow


@runtime_checkable
class DataFlowBuilderPlugin(Protocol):
    """Minimum language operation for bounded intra-procedural data flow."""

    language_id: LanguageId

    def build_data_flow(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        graph: ModuleCFG,
    ) -> ModuleDataFlow:
        """Build copied data-flow facts from immutable inputs and one CFG."""
        ...
