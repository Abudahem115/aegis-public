"""Stateful structural checker for one M13.2 security-bridge result."""

import re
from typing import cast

from ...parsers import CallExecutionKind, CallGraph, ScopeOwnershipKind, SourceSpan
from ...parsers.source_span_is_within import source_span_is_within
from ..data_flow import DefinitionKind
from ..interprocedural import InterproceduralFlow, call_edge_id, call_graph_sha256
from ..taint import TaintPolicy, taint_policy_sha256
from .constants import (
    INTERPROCEDURAL_TAINT_LIMITATIONS,
    INTERPROCEDURAL_TAINT_SCHEMA_VERSION,
)
from .interprocedural_taint_completeness import (
    InterproceduralTaintCompleteness,
)
from .interprocedural_taint_flow import InterproceduralTaintFlow
from .interprocedural_taint_flow_id import interprocedural_taint_flow_id
from .interprocedural_taint_flow_order_key import (
    interprocedural_taint_flow_order_key,
)
from .interprocedural_taint_module_input import InterproceduralTaintModuleInput
from .interprocedural_taint_seed import InterproceduralTaintSeed
from .interprocedural_taint_seed_id import interprocedural_taint_seed_id
from .interprocedural_taint_seed_order_key import (
    interprocedural_taint_seed_order_key,
)
from .interprocedural_taint_uncertainty import InterproceduralTaintUncertainty
from .interprocedural_taint_uncertainty_order_key import (
    interprocedural_taint_uncertainty_order_key,
)
from .limits import (
    MAX_INTERPROCEDURAL_TAINT_FLOWS,
    MAX_INTERPROCEDURAL_TAINT_REASON_LENGTH,
    MAX_INTERPROCEDURAL_TAINT_SEEDS,
    MAX_INTERPROCEDURAL_TAINT_UNCERTAINTIES,
)
from .project_interprocedural_taint import ProjectInterproceduralTaint
from .project_interprocedural_taint_id import project_interprocedural_taint_id


class ProjectInterproceduralTaintContractChecker:
    """Check deterministic identity and cross-layer provenance relationships."""

    def __init__(
        self,
        result: object,
        inputs: tuple[InterproceduralTaintModuleInput, ...],
        graph: CallGraph,
        neutral_flow: InterproceduralFlow,
        policy: TaintPolicy,
    ) -> None:
        self._result = result
        self._inputs = inputs
        self._graph = graph
        self._neutral_flow = neutral_flow
        self._policy = policy
        self._input_by_module_id = {
            value.module_input.module.module_id: value for value in inputs
        }
        self._binding_by_id = {
            value.binding_id: value for value in neutral_flow.bindings
        }
        source_sha256_by_module_id = {
            module_id: value.module_input.snapshot.sha256
            for module_id, value in self._input_by_module_id.items()
        }
        self._edge_by_id = {
            call_edge_id(edge, source_sha256_by_module_id): edge for edge in graph.edges
        }

    def error(self) -> str | None:
        """Return the first identity, ordering, or provenance violation."""

        result = self._result
        if not isinstance(result, ProjectInterproceduralTaint):
            return f"Expected ProjectInterproceduralTaint, got {type(result).__name__}."
        if (
            result.interprocedural_taint_schema_version
            != INTERPROCEDURAL_TAINT_SCHEMA_VERSION
            or not isinstance(result.result_id, str)
            or re.fullmatch(
                r"project-interprocedural-taint:[0-9a-f]{64}", result.result_id
            )
            is None
            or result.language_id is not self._graph.language_id
            or result.interprocedural_flow_id != self._neutral_flow.result_id
            or result.call_graph_sha256
            != call_graph_sha256(
                self._graph,
                tuple(value.module_input for value in self._inputs),
            )
            or result.policy_id != self._policy.policy_id
            or result.policy_version != self._policy.policy_version
            or result.policy_sha256 != taint_policy_sha256(self._policy)
            or result.limitations != INTERPROCEDURAL_TAINT_LIMITATIONS
        ):
            return "Interprocedural taint identity or upstream provenance is malformed."
        if (
            not isinstance(result.selected_binding_ids, tuple)
            or any(not isinstance(value, str) for value in result.selected_binding_ids)
            or result.selected_binding_ids != tuple(sorted(result.selected_binding_ids))
            or len(result.selected_binding_ids) != len(set(result.selected_binding_ids))
            or any(
                value not in self._binding_by_id
                for value in result.selected_binding_ids
            )
        ):
            return "Interprocedural taint binding selection is malformed."
        seed_error = self._seeds_error(result.seeds, result.selected_binding_ids)
        if seed_error is not None:
            return seed_error
        seed_by_id = {value.seed_id: value for value in result.seeds}
        flow_error = self._flows_error(result.flows, seed_by_id)
        if flow_error is not None:
            return flow_error
        uncertainty_error = self._uncertainties_error(
            result.uncertainties,
            result.selected_binding_ids,
            seed_by_id,
        )
        if uncertainty_error is not None:
            return uncertainty_error
        expected_completeness = (
            InterproceduralTaintCompleteness.PARTIAL
            if result.uncertainties
            else InterproceduralTaintCompleteness.COMPLETE
        )
        if result.completeness is not expected_completeness:
            return "Interprocedural taint completeness disagrees with uncertainty."
        if result.result_id != project_interprocedural_taint_id(result):
            return "Interprocedural taint result ID is not canonical."
        return None

    def _seeds_error(
        self,
        seeds: object,
        selected_binding_ids: tuple[str, ...],
    ) -> str | None:
        if not isinstance(seeds, tuple):
            return "Interprocedural taint seeds must be a bounded ordered tuple."
        raw_seeds = cast(tuple[object, ...], seeds)
        if len(raw_seeds) > MAX_INTERPROCEDURAL_TAINT_SEEDS or any(
            not isinstance(value, InterproceduralTaintSeed) for value in raw_seeds
        ):
            return "Interprocedural taint seeds must be a bounded ordered tuple."
        typed_seeds = cast(tuple[InterproceduralTaintSeed, ...], seeds)
        if typed_seeds != tuple(
            sorted(typed_seeds, key=interprocedural_taint_seed_order_key)
        ):
            return "Interprocedural taint seeds must be a bounded ordered tuple."
        seed_ids: list[str] = []
        upstream_keys: list[tuple[str, str]] = []
        for seed in typed_seeds:
            seed_ids.append(seed.seed_id)
            upstream_keys.append((seed.binding_id, seed.upstream_taint_flow_id))
            error = self._seed_error(seed, selected_binding_ids)
            if error is not None:
                return error
        if len(seed_ids) != len(set(seed_ids)) or len(upstream_keys) != len(
            set(upstream_keys)
        ):
            return "Interprocedural taint seed identities must be unique."
        return None

    def _seed_error(
        self,
        seed: InterproceduralTaintSeed,
        selected_binding_ids: tuple[str, ...],
    ) -> str | None:
        if not isinstance(seed.binding_id, str):
            return "Interprocedural taint seed provenance is malformed."
        binding = self._binding_by_id.get(seed.binding_id)
        if binding is None or seed.binding_id not in selected_binding_ids:
            return "Interprocedural taint seed references an unselected binding."
        caller = self._input_by_module_id[binding.caller_module_id]
        callee = self._input_by_module_id[binding.callee_module_id]
        edge = self._edge_by_id.get(binding.call_edge_id)
        caller_function = next(
            (
                value
                for value in caller.taint.functions
                if value.definition_id == binding.caller_definition_id
            ),
            None,
        )
        upstream = (
            next(
                (
                    value
                    for value in caller_function.flows
                    if value.flow_id == seed.upstream_taint_flow_id
                ),
                None,
            )
            if caller_function is not None
            else None
        )
        callee_data_flow = next(
            (
                value
                for value in callee.data_flow.functions
                if value.definition_id == binding.callee_definition_id
            ),
            None,
        )
        parameter = (
            next(
                (
                    value
                    for value in callee_data_flow.definitions
                    if value.definition_id == seed.parameter_definition_id
                ),
                None,
            )
            if callee_data_flow is not None
            else None
        )
        if (
            not isinstance(seed.seed_id, str)
            or re.fullmatch(r"interprocedural-taint-seed:[0-9a-f]{64}", seed.seed_id)
            is None
            or binding.caller_definition_id is None
            or seed.call_edge_id != binding.call_edge_id
            or seed.call_site_id != binding.call_site_id
            or seed.caller_module_id != binding.caller_module_id
            or seed.caller_definition_id != binding.caller_definition_id
            or seed.caller_source_sha256 != binding.caller_source_sha256
            or seed.callee_module_id != binding.callee_module_id
            or seed.callee_definition_id != binding.callee_definition_id
            or seed.callee_source_sha256 != binding.callee_source_sha256
            or seed.parameter_id != binding.parameter_id
            or seed.parameter_name != binding.parameter_name
            or seed.parameter_span != binding.parameter_span
            or upstream is None
            or edge is None
            or upstream.sink_span != binding.call_span
            or upstream.sink_target_path != edge.call.target_path
            or upstream.sink_argument_index != seed.caller_sink_argument_index
            or upstream.source_target_path != seed.source_target_path
            or upstream.source_span != seed.source_span
            or upstream.definition_chain != seed.caller_definition_chain
            or parameter is None
            or parameter.kind is not DefinitionKind.PARAMETER
            or parameter.name != binding.parameter_name
            or parameter.span != binding.parameter_span
            or seed.seed_id != interprocedural_taint_seed_id(seed)
        ):
            return "Interprocedural taint seed provenance is malformed."
        return None

    def _flows_error(
        self,
        flows: object,
        seed_by_id: dict[str, InterproceduralTaintSeed],
    ) -> str | None:
        if not isinstance(flows, tuple):
            return "Interprocedural taint flows must be a bounded ordered tuple."
        raw_flows = cast(tuple[object, ...], flows)
        if len(raw_flows) > MAX_INTERPROCEDURAL_TAINT_FLOWS or any(
            not isinstance(value, InterproceduralTaintFlow) for value in raw_flows
        ):
            return "Interprocedural taint flows must be a bounded ordered tuple."
        typed_flows = cast(tuple[InterproceduralTaintFlow, ...], flows)
        if typed_flows != tuple(
            sorted(typed_flows, key=interprocedural_taint_flow_order_key)
        ):
            return "Interprocedural taint flows must be a bounded ordered tuple."
        flow_ids: list[str] = []
        semantic_keys: list[tuple[str, SourceSpan, int]] = []
        for flow in typed_flows:
            flow_ids.append(flow.flow_id)
            semantic_keys.append(
                (flow.seed_id, flow.sink_span, flow.sink_argument_index)
            )
            error = self._flow_error(flow, seed_by_id)
            if error is not None:
                return error
        if len(flow_ids) != len(set(flow_ids)) or len(semantic_keys) != len(
            set(semantic_keys)
        ):
            return "Interprocedural taint flow identities must be unique."
        return None

    def _flow_error(
        self,
        flow: InterproceduralTaintFlow,
        seed_by_id: dict[str, InterproceduralTaintSeed],
    ) -> str | None:
        if not isinstance(flow.seed_id, str):
            return "Interprocedural taint flow provenance is malformed."
        seed = seed_by_id.get(flow.seed_id)
        if seed is None:
            return "Interprocedural taint flow references an absent seed."
        callee = self._input_by_module_id[seed.callee_module_id]
        function_data_flow = next(
            (
                value
                for value in callee.data_flow.functions
                if value.definition_id == seed.callee_definition_id
            ),
            None,
        )
        definition_ids: set[str] = (
            {value.definition_id for value in function_data_flow.definitions}
            if function_data_flow is not None
            else set()
        )
        if (
            not isinstance(flow.flow_id, str)
            or not isinstance(flow.sink_span, SourceSpan)
            or not isinstance(flow.sink_target_path, tuple)
            or not flow.sink_target_path
            or any(
                not isinstance(value, str) or not value or "\x00" in value
                for value in flow.sink_target_path
            )
            or not isinstance(flow.callee_definition_chain, tuple)
            or any(not isinstance(value, str) for value in flow.callee_definition_chain)
        ):
            return "Interprocedural taint flow provenance is malformed."
        runtime_calls = {
            (value.target_path, value.span)
            for value in callee.module_input.module.parsed_module.calls
            if value.execution_kind is CallExecutionKind.RUNTIME
            and value.scope.kind is ScopeOwnershipKind.DEFINITION
            and value.scope.definition_id == seed.callee_definition_id
        }
        if (
            re.fullmatch(r"interprocedural-taint-flow:[0-9a-f]{64}", flow.flow_id)
            is None
            or flow.binding_id != seed.binding_id
            or flow.call_edge_id != seed.call_edge_id
            or flow.callee_module_id != seed.callee_module_id
            or flow.callee_definition_id != seed.callee_definition_id
            or flow.callee_source_sha256 != seed.callee_source_sha256
            or flow.sink_target_path not in self._policy.sink_call_targets
            or (flow.sink_target_path, flow.sink_span) not in runtime_calls
            or function_data_flow is None
            or not source_span_is_within(flow.sink_span, function_data_flow.span)
            or isinstance(flow.sink_argument_index, bool)
            or not isinstance(flow.sink_argument_index, int)
            or flow.sink_argument_index < 0
            or not flow.callee_definition_chain
            or flow.callee_definition_chain[0] != seed.parameter_definition_id
            or len(flow.callee_definition_chain)
            != len(set(flow.callee_definition_chain))
            or any(
                value not in definition_ids for value in flow.callee_definition_chain
            )
            or flow.flow_id != interprocedural_taint_flow_id(flow)
        ):
            return "Interprocedural taint flow provenance is malformed."
        return None

    def _uncertainties_error(
        self,
        uncertainties: object,
        selected_binding_ids: tuple[str, ...],
        seed_by_id: dict[str, InterproceduralTaintSeed],
    ) -> str | None:
        if not isinstance(uncertainties, tuple):
            return "Interprocedural taint uncertainties must be bounded and ordered."
        raw_uncertainties = cast(tuple[object, ...], uncertainties)
        if len(raw_uncertainties) > MAX_INTERPROCEDURAL_TAINT_UNCERTAINTIES or any(
            not isinstance(value, InterproceduralTaintUncertainty)
            for value in raw_uncertainties
        ):
            return "Interprocedural taint uncertainties must be bounded and ordered."
        typed_uncertainties = cast(
            tuple[InterproceduralTaintUncertainty, ...], uncertainties
        )
        if typed_uncertainties != tuple(
            sorted(
                typed_uncertainties,
                key=interprocedural_taint_uncertainty_order_key,
            )
        ):
            return "Interprocedural taint uncertainties must be bounded and ordered."
        keys: list[tuple[str, str | None, str]] = []
        for value in typed_uncertainties:
            if not isinstance(value.binding_id, str) or not (
                value.seed_id is None or isinstance(value.seed_id, str)
            ):
                return "Interprocedural taint uncertainty provenance is malformed."
            keys.append((value.binding_id, value.seed_id, value.reason))
            binding = self._binding_by_id.get(value.binding_id)
            seed = seed_by_id.get(value.seed_id) if value.seed_id is not None else None
            if (
                binding is None
                or value.binding_id not in selected_binding_ids
                or (value.seed_id is not None and seed is None)
                or value.call_edge_id != binding.call_edge_id
                or value.caller_module_id != binding.caller_module_id
                or value.caller_definition_id != binding.caller_definition_id
                or value.callee_module_id != binding.callee_module_id
                or value.callee_definition_id != binding.callee_definition_id
                or not isinstance(value.reason, str)
                or len(value.reason) > MAX_INTERPROCEDURAL_TAINT_REASON_LENGTH
                or re.fullmatch(r"[a-z][a-z0-9_.-]*", value.reason) is None
            ):
                return "Interprocedural taint uncertainty provenance is malformed."
        if len(keys) != len(set(keys)):
            return "Interprocedural taint uncertainty must not be duplicated."
        return None
