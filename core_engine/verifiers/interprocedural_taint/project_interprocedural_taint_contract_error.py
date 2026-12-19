"""Return structural errors for one M13.2 result."""

from ...parsers import CallGraph
from ..interprocedural import InterproceduralFlow
from ..taint import TaintPolicy
from .interprocedural_taint_module_input import InterproceduralTaintModuleInput
from .project_interprocedural_taint_contract_checker import (
    ProjectInterproceduralTaintContractChecker,
)


def project_interprocedural_taint_contract_error(
    result: object,
    inputs: tuple[InterproceduralTaintModuleInput, ...],
    graph: CallGraph,
    interprocedural_flow: InterproceduralFlow,
    policy: TaintPolicy,
) -> str | None:
    """Return the first deterministic bridge-contract violation."""

    return ProjectInterproceduralTaintContractChecker(
        result,
        inputs,
        graph,
        interprocedural_flow,
        policy,
    ).error()
