"""Language-specific taint analyzer contract without import cycles."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ...parsers import LanguageId

if TYPE_CHECKING:
    from ...parsers import ProjectModule
    from ...validation import FileSnapshot
    from ..cfg import ModuleCFG
    from ..data_flow import ModuleDataFlow
    from ..taint import ModuleTaint, TaintPolicy


@runtime_checkable
class TaintAnalyzerPlugin(Protocol):
    """Minimum language operation for bounded policy-driven taint."""

    language_id: LanguageId

    def analyze_taint(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        graph: ModuleCFG,
        data_flow: ModuleDataFlow,
        policy: TaintPolicy,
    ) -> ModuleTaint:
        """Build copied taint facts from immutable upstream contracts."""
        ...
