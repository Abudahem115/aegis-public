"""Public validation for ProjectInterproceduralReturnTaint."""

from ...exceptions import VerifierContractError
from ...parsers import CallGraph
from ..interprocedural import InterproceduralModuleInput
from ..taint import TaintPolicy
from .project_interprocedural_return_taint import (
    ProjectInterproceduralReturnTaint,
)
from .project_interprocedural_return_taint_contract_checker import (
    project_interprocedural_return_taint_contract_checker,
)


def validate_project_interprocedural_return_taint(
    result: ProjectInterproceduralReturnTaint,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
    policy: TaintPolicy,
) -> None:
    """Validate ProjectInterproceduralReturnTaint or raise VerifierContractError."""

    err = project_interprocedural_return_taint_contract_checker(
        result,
        inputs,
        graph,
        policy,
    )
    if err is not None:
        raise VerifierContractError(err)
