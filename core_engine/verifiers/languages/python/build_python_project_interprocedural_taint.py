"""Build Python one-hop taint evidence from exact reusable inputs."""

from ....parsers import CallGraph, LanguageId
from ...interprocedural import InterproceduralFlow
from ...interprocedural_taint import (
    InterproceduralTaintModuleInput,
    ProjectInterproceduralTaint,
    validate_interprocedural_taint_inputs,
    validate_project_interprocedural_taint,
)
from ...taint import TaintPolicy
from .python_interprocedural_taint_bridge import PythonInterproceduralTaintBridge


def build_python_project_interprocedural_taint(
    inputs: tuple[InterproceduralTaintModuleInput, ...],
    graph: CallGraph,
    interprocedural_flow: InterproceduralFlow,
    selected_binding_ids: tuple[str, ...],
    policy: TaintPolicy,
) -> ProjectInterproceduralTaint:
    """Seed callee parameters without rebuilding CFG or Data Flow."""

    validate_interprocedural_taint_inputs(
        inputs,
        graph,
        interprocedural_flow,
        selected_binding_ids,
        policy,
        LanguageId.PYTHON,
    )
    result = PythonInterproceduralTaintBridge(
        inputs,
        graph,
        interprocedural_flow,
        selected_binding_ids,
        policy,
    ).build()
    validate_project_interprocedural_taint(
        result,
        inputs,
        graph,
        interprocedural_flow,
        policy,
    )
    return result
