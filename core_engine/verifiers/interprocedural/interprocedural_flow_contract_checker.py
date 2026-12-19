"""Stateful structural checker for one interprocedural result."""

import re
from typing import cast

from ...parsers import (
    CallExecutionKind,
    CallGraph,
    CallResolutionStatus,
    SourceSpan,
)
from ...parsers.source_span_is_within import source_span_is_within
from .argument_value_id import argument_value_id
from .call_argument_binding import CallArgumentBinding
from .call_argument_binding_id import call_argument_binding_id
from .call_argument_binding_order_key import call_argument_binding_order_key
from .call_argument_kind import CallArgumentKind
from .call_edge_id import call_edge_id
from .call_graph_sha256 import call_graph_sha256
from .call_site_id import call_site_id
from .constants import (
    INTERPROCEDURAL_LIMITATIONS,
    INTERPROCEDURAL_SCHEMA_VERSION,
)
from .interprocedural_completeness import InterproceduralCompleteness
from .interprocedural_flow import InterproceduralFlow
from .interprocedural_flow_id import interprocedural_flow_id
from .interprocedural_module_input import InterproceduralModuleInput
from .interprocedural_module_provenance import InterproceduralModuleProvenance
from .interprocedural_module_provenance_order_key import (
    interprocedural_module_provenance_order_key,
)
from .interprocedural_uncertainty import InterproceduralUncertainty
from .interprocedural_uncertainty_order_key import (
    interprocedural_uncertainty_order_key,
)
from .limits import (
    MAX_INTERPROCEDURAL_BINDINGS,
    MAX_INTERPROCEDURAL_BINDINGS_PER_CALL,
    MAX_INTERPROCEDURAL_REASON_LENGTH,
    MAX_INTERPROCEDURAL_UNCERTAINTIES,
)
from .parameter_id import parameter_id
from .parameter_kind import ParameterKind


class InterproceduralFlowContractChecker:
    """Check deterministic identity and cross-source provenance relationships."""

    def __init__(
        self,
        result: object,
        inputs: tuple[InterproceduralModuleInput, ...],
        graph: CallGraph,
    ) -> None:
        self._result = result
        self._inputs = inputs
        self._graph = graph
        self._input_by_module_id = {value.module.module_id: value for value in inputs}
        self._source_sha256_by_module_id = {
            module_id: value.snapshot.sha256
            for module_id, value in self._input_by_module_id.items()
        }
        self._selected_edges = tuple(
            edge
            for edge in graph.edges
            if edge.status is CallResolutionStatus.RESOLVED
            and edge.call.execution_kind is CallExecutionKind.RUNTIME
        )
        self._edge_by_id = {
            call_edge_id(edge, self._source_sha256_by_module_id): edge
            for edge in self._selected_edges
        }

    def error(self) -> str | None:
        """Return the first schema, ordering, identity, or provenance violation."""

        result = self._result
        if not isinstance(result, InterproceduralFlow):
            return f"Expected InterproceduralFlow, got {type(result).__name__}."
        if (
            result.interprocedural_schema_version != INTERPROCEDURAL_SCHEMA_VERSION
            or not isinstance(result.result_id, str)
            or re.fullmatch(r"interprocedural-flow:[0-9a-f]{64}", result.result_id)
            is None
            or result.language_id is not self._graph.language_id
            or not isinstance(result.call_graph_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", result.call_graph_sha256) is None
        ):
            return "Interprocedural result identity or schema is malformed."
        if result.call_graph_sha256 != call_graph_sha256(
            self._graph,
            self._inputs,
        ):
            return "Interprocedural result references the wrong CallGraph provenance."
        if result.limitations != INTERPROCEDURAL_LIMITATIONS:
            return "Interprocedural limitations are not the reviewed M13.1 profile."
        module_error = self._module_error(result.modules)
        if module_error is not None:
            return module_error
        expected_edge_ids = tuple(
            call_edge_id(edge, self._source_sha256_by_module_id)
            for edge in self._selected_edges
        )
        if (
            not isinstance(result.evaluated_call_edge_ids, tuple)
            or result.evaluated_call_edge_ids != expected_edge_ids
            or len(result.evaluated_call_edge_ids)
            != len(set(result.evaluated_call_edge_ids))
        ):
            return "Every resolved runtime call edge must be evaluated exactly once."
        if (
            not isinstance(result.bindings, tuple)
            or len(result.bindings) > MAX_INTERPROCEDURAL_BINDINGS
            or any(
                not isinstance(value, CallArgumentBinding) for value in result.bindings
            )
            or result.bindings
            != tuple(sorted(result.bindings, key=call_argument_binding_order_key))
        ):
            return "Interprocedural bindings must be a bounded ordered tuple."
        binding_ids: list[str] = []
        argument_keys: list[tuple[str, str]] = []
        parameter_keys: list[tuple[str, str]] = []
        binding_counts: dict[str, int] = {}
        for binding in result.bindings:
            binding_error = self._binding_error(binding)
            if binding_error is not None:
                return binding_error
            binding_ids.append(binding.binding_id)
            argument_keys.append((binding.call_edge_id, binding.argument_value_id))
            parameter_keys.append((binding.call_edge_id, binding.parameter_id))
            binding_counts[binding.call_edge_id] = (
                binding_counts.get(binding.call_edge_id, 0) + 1
            )
        if len(binding_ids) != len(set(binding_ids)):
            return "Interprocedural binding IDs must be unique."
        if len(argument_keys) != len(set(argument_keys)):
            return "One call argument cannot bind more than one parameter."
        if len(parameter_keys) != len(set(parameter_keys)):
            return "One call parameter cannot receive more than one explicit argument."
        if any(
            count > MAX_INTERPROCEDURAL_BINDINGS_PER_CALL
            for count in binding_counts.values()
        ):
            return "Per-call interprocedural binding budget is exceeded."
        if (
            not isinstance(result.uncertainties, tuple)
            or len(result.uncertainties) > MAX_INTERPROCEDURAL_UNCERTAINTIES
            or any(
                not isinstance(value, InterproceduralUncertainty)
                for value in result.uncertainties
            )
            or result.uncertainties
            != tuple(
                sorted(
                    result.uncertainties,
                    key=interprocedural_uncertainty_order_key,
                )
            )
        ):
            return "Interprocedural uncertainties must be a bounded ordered tuple."
        uncertainty_keys: list[tuple[str, str]] = []
        for uncertainty in result.uncertainties:
            uncertainty_error = self._uncertainty_error(uncertainty)
            if uncertainty_error is not None:
                return uncertainty_error
            uncertainty_keys.append((uncertainty.call_edge_id, uncertainty.reason))
        if len(uncertainty_keys) != len(set(uncertainty_keys)):
            return "Call-scoped interprocedural uncertainty cannot be duplicated."
        expected_completeness = (
            InterproceduralCompleteness.PARTIAL
            if result.uncertainties
            else InterproceduralCompleteness.COMPLETE
        )
        if result.completeness is not expected_completeness:
            return "Interprocedural completeness disagrees with scoped uncertainty."
        if result.result_id != interprocedural_flow_id(result):
            return "Interprocedural result ID does not match its canonical payload."
        return None

    def _module_error(
        self,
        modules: object,
    ) -> str | None:
        if not isinstance(modules, tuple):
            return "Interprocedural module provenance must be an immutable tuple."
        raw_modules = cast(tuple[object, ...], modules)
        if any(
            not isinstance(value, InterproceduralModuleProvenance)
            for value in raw_modules
        ):
            return "Interprocedural module provenance must be an immutable tuple."
        typed_modules = cast(tuple[InterproceduralModuleProvenance, ...], modules)
        expected = tuple(
            sorted(
                (
                    InterproceduralModuleProvenance(
                        module_id=value.module.module_id,
                        path=value.snapshot.path,
                        source_sha256=value.snapshot.sha256,
                    )
                    for value in self._inputs
                ),
                key=interprocedural_module_provenance_order_key,
            )
        )
        if typed_modules != expected:
            return "Interprocedural module provenance does not match exact inputs."
        return None

    def _binding_error(self, binding: CallArgumentBinding) -> str | None:
        edge = self._edge_by_id.get(binding.call_edge_id)
        if edge is None or edge.callee is None:
            return "Interprocedural binding references an unevaluated call edge."
        caller_input = self._input_by_module_id[edge.caller_module_id]
        callee_input = self._input_by_module_id[edge.callee.module_id]
        callee_definition = next(
            (
                value
                for value in callee_input.module.parsed_module.definitions
                if value.definition_id == edge.callee.definition_id
            ),
            None,
        )
        if callee_definition is None:
            return "Interprocedural binding callee definition is absent."
        if (
            re.fullmatch(r"argument-binding:[0-9a-f]{64}", binding.binding_id) is None
            or re.fullmatch(r"call-edge:[0-9a-f]{64}", binding.call_edge_id) is None
            or re.fullmatch(r"call-site:[0-9a-f]{64}", binding.call_site_id) is None
            or re.fullmatch(
                r"argument-value:[0-9a-f]{64}",
                binding.argument_value_id,
            )
            is None
            or re.fullmatch(r"parameter:[0-9a-f]{64}", binding.parameter_id) is None
        ):
            return "Interprocedural binding contains a malformed identity."
        if (
            binding.caller_module_id != edge.caller_module_id
            or binding.caller_definition_id != edge.caller_definition_id
            or binding.callee_module_id != edge.callee.module_id
            or binding.callee_definition_id != edge.callee.definition_id
            or binding.caller_source_sha256 != caller_input.snapshot.sha256
            or binding.callee_source_sha256 != callee_input.snapshot.sha256
            or binding.call_span != edge.call.span
            or binding.call_site_id != call_site_id(edge, caller_input.snapshot.sha256)
        ):
            return "Interprocedural binding edge provenance is inconsistent."
        if (
            not isinstance(binding.call_span, SourceSpan)
            or not source_span_is_within(
                binding.argument_span,
                binding.call_span,
            )
            or binding.argument_span.start_byte >= binding.argument_span.end_byte
            or not source_span_is_within(
                binding.parameter_span,
                callee_definition.span,
            )
            or binding.parameter_span.start_byte >= binding.parameter_span.end_byte
        ):
            return "Interprocedural binding spans are malformed or out of scope."
        if (
            not isinstance(binding.argument_kind, CallArgumentKind)
            or not isinstance(binding.parameter_kind, ParameterKind)
            or isinstance(binding.parameter_position, bool)
            or not isinstance(binding.parameter_position, int)
            or binding.parameter_position < 0
            or not isinstance(binding.parameter_name, str)
            or not binding.parameter_name
            or "\x00" in binding.parameter_name
        ):
            return "Interprocedural argument or parameter metadata is malformed."
        if binding.argument_kind is CallArgumentKind.POSITIONAL and (
            isinstance(binding.argument_position, bool)
            or not isinstance(binding.argument_position, int)
            or binding.argument_position < 0
            or binding.argument_name is not None
        ):
            return "Positional argument metadata is inconsistent."
        if binding.argument_kind is CallArgumentKind.KEYWORD and (
            binding.argument_position is not None
            or not isinstance(binding.argument_name, str)
            or not binding.argument_name
            or "\x00" in binding.argument_name
        ):
            return "Keyword argument metadata is inconsistent."
        if binding.argument_value_id != argument_value_id(
            binding.caller_module_id,
            binding.caller_source_sha256,
            binding.argument_span,
        ):
            return "Interprocedural argument value ID is not canonical."
        if binding.parameter_id != parameter_id(
            binding.callee_module_id,
            binding.callee_definition_id,
            binding.callee_source_sha256,
            binding.parameter_name,
            binding.parameter_kind,
            binding.parameter_position,
            binding.parameter_span,
        ):
            return "Interprocedural parameter ID is not canonical."
        if binding.binding_id != call_argument_binding_id(binding):
            return "Interprocedural binding ID is not canonical."
        return None

    def _uncertainty_error(
        self,
        uncertainty: InterproceduralUncertainty,
    ) -> str | None:
        edge = self._edge_by_id.get(uncertainty.call_edge_id)
        if edge is None or edge.callee is None:
            return "Interprocedural uncertainty references an unevaluated call edge."
        caller_input = self._input_by_module_id[edge.caller_module_id]
        callee_input = self._input_by_module_id[edge.callee.module_id]
        if (
            uncertainty.caller_module_id != edge.caller_module_id
            or uncertainty.caller_definition_id != edge.caller_definition_id
            or uncertainty.callee_module_id != edge.callee.module_id
            or uncertainty.callee_definition_id != edge.callee.definition_id
            or uncertainty.caller_source_sha256 != caller_input.snapshot.sha256
            or uncertainty.callee_source_sha256 != callee_input.snapshot.sha256
            or uncertainty.call_span != edge.call.span
            or uncertainty.call_site_id
            != call_site_id(edge, caller_input.snapshot.sha256)
        ):
            return "Interprocedural uncertainty edge provenance is inconsistent."
        if (
            not isinstance(uncertainty.reason, str)
            or len(uncertainty.reason) > MAX_INTERPROCEDURAL_REASON_LENGTH
            or re.fullmatch(r"[a-z][a-z0-9_.-]*", uncertainty.reason) is None
        ):
            return "Interprocedural uncertainty reason is malformed."
        return None
