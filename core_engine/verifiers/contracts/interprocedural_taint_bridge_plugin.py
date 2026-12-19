"""Language-specific one-hop security-bridge contract."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ...parsers import LanguageId

if TYPE_CHECKING:
    from ...parsers import CallGraph
    from ..interprocedural import InterproceduralFlow
    from ..interprocedural_taint import (
        InterproceduralTaintModuleInput,
        ProjectInterproceduralTaint,
    )
    from ..taint import TaintPolicy


@runtime_checkable
class InterproceduralTaintBridgePlugin(Protocol):
    """Minimum operation for explicit seeded parameter propagation."""

    language_id: LanguageId

    def analyze_interprocedural_taint(
        self,
        inputs: tuple[InterproceduralTaintModuleInput, ...],
        graph: CallGraph,
        interprocedural_flow: InterproceduralFlow,
        selected_binding_ids: tuple[str, ...],
        policy: TaintPolicy,
    ) -> ProjectInterproceduralTaint:
        """Return copied one-hop taint evidence without native syntax objects."""
        ...
