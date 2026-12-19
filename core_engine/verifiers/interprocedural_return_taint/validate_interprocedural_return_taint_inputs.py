"""Validation for return taint bridge input arguments."""

from ...exceptions import VerifierContractError
from ...parsers import CallGraph, LanguageId
from ..interprocedural_return import ProjectReturnBindings
from ..interprocedural_taint import InterproceduralTaintModuleInput
from ..taint import TaintPolicy


def validate_interprocedural_return_taint_inputs(
    inputs: tuple[InterproceduralTaintModuleInput, ...],
    graph: CallGraph,
    return_bindings: ProjectReturnBindings,
    selected_binding_ids: tuple[str, ...],
    policy: TaintPolicy,
    expected_language_id: LanguageId,
) -> None:
    """Validate return taint bridge inputs before execution."""

    if graph.language_id is not expected_language_id:
        raise VerifierContractError(
            f"Expected {expected_language_id} call graph, got {graph.language_id}."
        )
    if not inputs:
        raise VerifierContractError(
            "Interprocedural return taint inputs cannot be empty."
        )
    binding_id_set = {b.binding_id for b in return_bindings.bindings}
    for b_id in selected_binding_ids:
        if b_id not in binding_id_set:
            raise VerifierContractError(
                f"Selected binding_id {b_id!r} not found in ReturnBindings."
            )
