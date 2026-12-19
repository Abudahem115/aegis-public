"""Validate exact reusable facts before one-hop security bridging."""

from ...exceptions import VerifierContractError
from ...parsers import CallGraph, LanguageId
from ..cfg import validate_module_cfg
from ..data_flow import validate_module_data_flow
from ..interprocedural import (
    InterproceduralFlow,
    call_edge_id,
    validate_interprocedural_flow,
)
from ..taint import TaintPolicy, validate_module_taint, validate_taint_policy
from .interprocedural_taint_module_input import InterproceduralTaintModuleInput
from .limits import MAX_INTERPROCEDURAL_TAINT_MODULES, MAX_SELECTED_BINDINGS


def validate_interprocedural_taint_inputs(
    inputs: tuple[InterproceduralTaintModuleInput, ...],
    graph: CallGraph,
    interprocedural_flow: InterproceduralFlow,
    selected_binding_ids: tuple[str, ...],
    policy: TaintPolicy,
    language_id: LanguageId,
) -> None:
    """Reject forged selection, mismatched provenance, or invalid upstream facts."""

    if not isinstance(language_id, LanguageId):
        raise TypeError("language_id must be a LanguageId")
    if not isinstance(inputs, tuple) or any(
        not isinstance(value, InterproceduralTaintModuleInput) for value in inputs
    ):
        raise VerifierContractError(
            "Interprocedural taint input must be a tuple of explicit module facts."
        )
    if len(inputs) > MAX_INTERPROCEDURAL_TAINT_MODULES:
        raise VerifierContractError(
            "Interprocedural taint module budget exceeded.",
            f"Limit: {MAX_INTERPROCEDURAL_TAINT_MODULES}.",
        )
    if not isinstance(graph, CallGraph):
        raise VerifierContractError("Interprocedural taint requires a CallGraph.")
    if not isinstance(interprocedural_flow, InterproceduralFlow):
        raise VerifierContractError(
            "Interprocedural taint requires an M13.1 flow result."
        )
    if (
        not isinstance(selected_binding_ids, tuple)
        or any(not isinstance(value, str) for value in selected_binding_ids)
        or selected_binding_ids != tuple(sorted(selected_binding_ids))
        or len(selected_binding_ids) != len(set(selected_binding_ids))
    ):
        raise VerifierContractError(
            "Selected interprocedural binding IDs must be a sorted unique tuple."
        )
    if len(selected_binding_ids) > MAX_SELECTED_BINDINGS:
        raise VerifierContractError(
            "Selected interprocedural binding budget exceeded.",
            f"Limit: {MAX_SELECTED_BINDINGS}.",
        )
    validate_taint_policy(policy)
    module_ids = tuple(value.module_input.module.module_id for value in inputs)
    if len(module_ids) != len(set(module_ids)):
        raise VerifierContractError("Interprocedural taint module IDs must be unique.")
    neutral_inputs = tuple(value.module_input for value in inputs)
    validate_interprocedural_flow(interprocedural_flow, neutral_inputs, graph)
    if graph.language_id is not language_id:
        raise VerifierContractError(
            "Interprocedural taint language does not match the CallGraph."
        )
    for value in inputs:
        module = value.module_input.module
        validate_module_cfg(value.cfg)
        validate_module_data_flow(value.data_flow, value.cfg)
        validate_module_taint(
            value.taint,
            module,
            value.cfg,
            value.data_flow,
            policy,
        )
        if (
            module.parsed_module.language_id is not language_id
            or value.cfg.module_id != module.module_id
            or value.data_flow.module_id != module.module_id
            or value.taint.module_id != module.module_id
        ):
            raise VerifierContractError(
                "Interprocedural taint module facts do not share language and identity."
            )
    binding_by_id = {value.binding_id: value for value in interprocedural_flow.bindings}
    missing = tuple(
        value for value in selected_binding_ids if value not in binding_by_id
    )
    if missing:
        raise VerifierContractError(
            "Selected interprocedural binding is absent from M13.1 evidence.",
            f"Binding: {missing[0]!r}.",
        )
    source_sha256_by_module_id = {
        value.module_input.module.module_id: value.module_input.snapshot.sha256
        for value in inputs
    }
    edge_by_id = {
        call_edge_id(edge, source_sha256_by_module_id): edge for edge in graph.edges
    }
    sink_targets = frozenset(policy.sink_call_targets)
    for binding_id in selected_binding_ids:
        binding = binding_by_id[binding_id]
        edge = edge_by_id.get(binding.call_edge_id)
        if edge is None or edge.call.target_path not in sink_targets:
            raise VerifierContractError(
                "Selected binding boundary is not a sink in the supplied taint policy.",
                f"Binding: {binding_id!r}.",
            )
