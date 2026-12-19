"""Language-specific argument-to-parameter mapping contract."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ...parsers import LanguageId

if TYPE_CHECKING:
    from ...parsers import CallGraph
    from ..interprocedural import InterproceduralFlow, InterproceduralModuleInput


@runtime_checkable
class InterproceduralFlowPlugin(Protocol):
    """Minimum language operation for exact resolved boundary mapping."""

    language_id: LanguageId

    def build_interprocedural_flow(
        self,
        inputs: tuple[InterproceduralModuleInput, ...],
        graph: CallGraph,
    ) -> InterproceduralFlow:
        """Return copied neutral value bindings from immutable project inputs."""
        ...
