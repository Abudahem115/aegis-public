"""Typed public validation for project interprocedural results."""

from ...exceptions import VerifierContractError
from ...parsers import CallGraph
from .interprocedural_flow import InterproceduralFlow
from .interprocedural_flow_contract_error import (
    interprocedural_flow_contract_error,
)
from .interprocedural_module_input import InterproceduralModuleInput
from .validate_interprocedural_inputs import validate_interprocedural_inputs


def validate_interprocedural_flow(
    result: InterproceduralFlow,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
) -> None:
    """Raise a typed error for invalid provenance, identity, or ordering."""

    validate_interprocedural_inputs(inputs, graph, graph.language_id)
    error = interprocedural_flow_contract_error(result, inputs, graph)
    if error is not None:
        raise VerifierContractError(
            "Interprocedural flow validation failed.",
            error,
        )
