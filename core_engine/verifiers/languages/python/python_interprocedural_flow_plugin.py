"""Python implementation of the neutral interprocedural contract."""

from ....parsers import CallGraph, LanguageId
from ...interprocedural import InterproceduralFlow, InterproceduralModuleInput


class PythonInterproceduralFlowPlugin:
    """Stateless Python mapper over exact snapshots and resolved CallGraph edges."""

    language_id = LanguageId.PYTHON

    def build_interprocedural_flow(
        self,
        inputs: tuple[InterproceduralModuleInput, ...],
        graph: CallGraph,
    ) -> InterproceduralFlow:
        """Delegate to the bounded Python M13.1 vertical slice."""

        from .build_python_interprocedural_flow import (
            build_python_interprocedural_flow,
        )

        return build_python_interprocedural_flow(inputs, graph)
