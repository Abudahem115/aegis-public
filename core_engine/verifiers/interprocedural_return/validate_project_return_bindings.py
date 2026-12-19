"""Public validator for ProjectReturnBindings."""

from ...exceptions import VerifierContractError
from ...parsers import CallGraph
from ..interprocedural import InterproceduralModuleInput
from .project_return_bindings import ProjectReturnBindings
from .project_return_bindings_contract_checker import (
    project_return_bindings_contract_checker,
)


def validate_project_return_bindings(
    result: ProjectReturnBindings,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
) -> None:
    """Validate ProjectReturnBindings or raise VerifierContractError."""

    err = project_return_bindings_contract_checker(result, inputs, graph)
    if err is not None:
        raise VerifierContractError(err)
