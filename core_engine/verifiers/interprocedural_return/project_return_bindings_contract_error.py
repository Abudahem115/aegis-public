"""Contract error helper for ProjectReturnBindings."""

from ...parsers import CallGraph
from ..interprocedural import InterproceduralModuleInput
from .project_return_bindings import ProjectReturnBindings
from .project_return_bindings_contract_checker import (
    project_return_bindings_contract_checker,
)


def project_return_bindings_contract_error(
    result: ProjectReturnBindings,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
) -> str | None:
    """Check ProjectReturnBindings and return error string if invalid."""

    return project_return_bindings_contract_checker(result, inputs, graph)
