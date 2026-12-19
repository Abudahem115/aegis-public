"""Build Python argument-to-parameter evidence from exact project inputs."""

from ....parsers import CallGraph
from ...interprocedural import (
    InterproceduralFlow,
    InterproceduralModuleInput,
    validate_interprocedural_flow,
    validate_interprocedural_inputs,
)
from .python_interprocedural_mapper import PythonInterproceduralMapper


def build_python_interprocedural_flow(
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
) -> InterproceduralFlow:
    """Return neutral copied bindings without changing closed parser layers."""

    validate_interprocedural_inputs(inputs, graph, graph.language_id)
    mapper = PythonInterproceduralMapper(inputs, graph)
    result = mapper.build()
    validate_interprocedural_flow(result, inputs, graph)
    return result
