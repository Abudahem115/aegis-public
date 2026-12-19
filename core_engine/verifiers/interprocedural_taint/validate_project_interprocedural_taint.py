"""Typed public validation for one M13.2 result."""

from ...exceptions import VerifierContractError
from ...parsers import CallGraph
from ..interprocedural import InterproceduralFlow
from ..taint import TaintPolicy
from .interprocedural_taint_module_input import InterproceduralTaintModuleInput
from .project_interprocedural_taint import ProjectInterproceduralTaint
from .project_interprocedural_taint_contract_error import (
    project_interprocedural_taint_contract_error,
)
from .validate_interprocedural_taint_inputs import (
    validate_interprocedural_taint_inputs,
)


def validate_project_interprocedural_taint(
    result: ProjectInterproceduralTaint,
    inputs: tuple[InterproceduralTaintModuleInput, ...],
    graph: CallGraph,
    interprocedural_flow: InterproceduralFlow,
    policy: TaintPolicy,
) -> None:
    """Raise a typed error for invalid identity, evidence, or provenance."""

    validate_interprocedural_taint_inputs(
        inputs,
        graph,
        interprocedural_flow,
        result.selected_binding_ids,
        policy,
        graph.language_id,
    )
    error = project_interprocedural_taint_contract_error(
        result,
        inputs,
        graph,
        interprocedural_flow,
        policy,
    )
    if error is not None:
        raise VerifierContractError(
            "Interprocedural taint validation failed.",
            error,
        )
