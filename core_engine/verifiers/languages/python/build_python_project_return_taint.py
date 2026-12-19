"""Build Python project return taint result."""

from ....parsers import CallGraph, LanguageId
from ...interprocedural_return import ProjectReturnBindings
from ...interprocedural_return_taint import (
    ProjectInterproceduralReturnTaint,
    validate_interprocedural_return_taint_inputs,
)
from ...interprocedural_taint import InterproceduralTaintModuleInput
from ...taint import TaintPolicy
from .python_return_taint_bridge import PythonReturnTaintBridge


def build_python_project_return_taint(
    inputs: tuple[InterproceduralTaintModuleInput, ...],
    graph: CallGraph,
    return_bindings: ProjectReturnBindings,
    selected_binding_ids: tuple[str, ...],
    policy: TaintPolicy,
) -> ProjectInterproceduralReturnTaint:
    """Propagate return taint through Python call graphs."""

    validate_interprocedural_return_taint_inputs(
        inputs,
        graph,
        return_bindings,
        selected_binding_ids,
        policy,
        LanguageId.PYTHON,
    )
    return PythonReturnTaintBridge(
        inputs,
        graph,
        return_bindings,
        selected_binding_ids,
        policy,
    ).build()
