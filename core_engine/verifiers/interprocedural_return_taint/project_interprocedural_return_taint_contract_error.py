"""Contract error helper for ProjectInterproceduralReturnTaint."""

from ...parsers import CallGraph
from ..interprocedural import InterproceduralModuleInput
from ..taint import TaintPolicy
from .project_interprocedural_return_taint import (
    ProjectInterproceduralReturnTaint,
)
from .project_interprocedural_return_taint_contract_checker import (
    project_interprocedural_return_taint_contract_checker,
)


def project_interprocedural_return_taint_contract_error(
    result: ProjectInterproceduralReturnTaint,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
    policy: TaintPolicy,
) -> str | None:
    """Check ProjectInterproceduralReturnTaint and return error string if invalid."""

    return project_interprocedural_return_taint_contract_checker(
        result,
        inputs,
        graph,
        policy,
    )
