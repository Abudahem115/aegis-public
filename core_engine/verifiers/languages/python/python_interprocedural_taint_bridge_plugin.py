"""Python implementation of the one-hop security-bridge contract."""

from ....parsers import CallGraph, LanguageId
from ...interprocedural import InterproceduralFlow
from ...interprocedural_taint import (
    InterproceduralTaintModuleInput,
    ProjectInterproceduralTaint,
)
from ...taint import TaintPolicy


class PythonInterproceduralTaintBridgePlugin:
    """Stateless bridge over exact snapshots and reusable verifier facts."""

    language_id = LanguageId.PYTHON

    def analyze_interprocedural_taint(
        self,
        inputs: tuple[InterproceduralTaintModuleInput, ...],
        graph: CallGraph,
        interprocedural_flow: InterproceduralFlow,
        selected_binding_ids: tuple[str, ...],
        policy: TaintPolicy,
    ) -> ProjectInterproceduralTaint:
        """Delegate to the bounded Python M13.2 vertical slice."""

        from .build_python_project_interprocedural_taint import (
            build_python_project_interprocedural_taint,
        )

        return build_python_project_interprocedural_taint(
            inputs,
            graph,
            interprocedural_flow,
            selected_binding_ids,
            policy,
        )
