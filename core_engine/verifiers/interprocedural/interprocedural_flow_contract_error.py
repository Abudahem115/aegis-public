"""Return structural errors for an interprocedural result."""

from ...parsers import CallGraph
from .interprocedural_flow_contract_checker import (
    InterproceduralFlowContractChecker,
)
from .interprocedural_module_input import InterproceduralModuleInput


def interprocedural_flow_contract_error(
    result: object,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
) -> str | None:
    """Return the first deterministic result-contract violation."""

    return InterproceduralFlowContractChecker(result, inputs, graph).error()
