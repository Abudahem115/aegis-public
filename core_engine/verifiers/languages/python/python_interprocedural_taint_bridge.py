"""Bounded Python implementation of the M13.2 security bridge."""

from dataclasses import replace

from ....exceptions import (
    TaintAnalysisError,
    VerifierContractError,
    VerifierResourceLimitError,
)
from ....parsers import (
    CallExecutionKind,
    CallGraph,
    LanguageId,
    ScopeOwnershipKind,
    SourceSpan,
)
from ....parsers.languages.python.linking.link_python_modules import (
    link_python_modules,
)
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.languages.python.source_span_from_node import (
    source_span_from_node,
)
from ...data_flow import DataFlowCompleteness, DefinitionKind, FunctionDataFlow
from ...interprocedural import (
    CallArgumentBinding,
    InterproceduralFlow,
    call_edge_id,
    call_graph_sha256,
)
from ...interprocedural.limits import (
    MAX_PYTHON_ARGUMENTS_PER_CALL,
    MAX_PYTHON_SYNTAX_NODES_PER_MODULE,
)
from ...interprocedural_taint import (
    InterproceduralTaintCompleteness,
    InterproceduralTaintFlow,
    InterproceduralTaintModuleInput,
    InterproceduralTaintSeed,
    InterproceduralTaintUncertainty,
    ProjectInterproceduralTaint,
    interprocedural_taint_seed_id,
    project_interprocedural_taint_id,
)
from ...interprocedural_taint.constants import (
    INTERPROCEDURAL_TAINT_LIMITATIONS,
    INTERPROCEDURAL_TAINT_SCHEMA_VERSION,
)
from ...interprocedural_taint.interprocedural_taint_flow_order_key import (
    interprocedural_taint_flow_order_key,
)
from ...interprocedural_taint.interprocedural_taint_seed_order_key import (
    interprocedural_taint_seed_order_key,
)
from ...interprocedural_taint.interprocedural_taint_uncertainty_order_key import (
    interprocedural_taint_uncertainty_order_key,
)
from ...interprocedural_taint.limits import (
    MAX_INTERPROCEDURAL_TAINT_FLOWS,
    MAX_INTERPROCEDURAL_TAINT_SEEDS,
    MAX_INTERPROCEDURAL_TAINT_UNCERTAINTIES,
)
from ...taint import TaintCompleteness, TaintPolicy, taint_policy_sha256
from .build_python_seeded_taint_flows import build_python_seeded_taint_flows
from .extract_python_taint_syntax_facts import (
    extract_python_taint_syntax_facts,
)
from .python_function_nodes import python_function_nodes
from .python_interprocedural_taint_call_arguments import (
    PythonInterproceduralTaintCallArguments,
)
from .python_taint_call_order_key import python_taint_call_order_key
from .python_taint_reachable_cfg_node_ids import (
    python_taint_reachable_cfg_node_ids,
)
from .solve_python_seeded_taint_definition_paths import (
    solve_python_seeded_taint_definition_paths,
)


class PythonInterproceduralTaintBridge:
    """Seed exact callee parameters from existing caller taint evidence."""

    def __init__(
        self,
        inputs: tuple[InterproceduralTaintModuleInput, ...],
        graph: CallGraph,
        neutral_flow: InterproceduralFlow,
        selected_binding_ids: tuple[str, ...],
        policy: TaintPolicy,
    ) -> None:
        self._inputs = inputs
        self._graph = graph
        self._neutral_flow = neutral_flow
        self._selected_binding_ids = selected_binding_ids
        self._policy = policy
        self._input_by_module_id = {
            value.module_input.module.module_id: value for value in inputs
        }
        self._binding_by_id = {
            value.binding_id: value for value in neutral_flow.bindings
        }
        self._source_sha256_by_module_id = {
            module_id: value.module_input.snapshot.sha256
            for module_id, value in self._input_by_module_id.items()
        }
        self._edge_by_id = {
            call_edge_id(edge, self._source_sha256_by_module_id): edge
            for edge in graph.edges
        }

    def build(self) -> ProjectInterproceduralTaint:
        """Return one-hop seeds, sink flows, and scoped uncertainty."""

        if self._graph.language_id is not LanguageId.PYTHON:
            raise VerifierContractError(
                "Python interprocedural taint received non-Python provenance."
            )
        canonical_graph = link_python_modules(
            tuple(value.module_input.module for value in self._inputs)
        )
        if canonical_graph != self._graph:
            raise VerifierContractError(
                "Supplied Python CallGraph is not the canonical linker result.",
                "Re-link the exact immutable modules before security bridging.",
            )
        selected_call_spans_by_module_id: dict[str, set[SourceSpan]] = {}
        for binding_id in self._selected_binding_ids:
            binding = self._binding_by_id[binding_id]
            selected_call_spans_by_module_id.setdefault(
                binding.caller_module_id,
                set(),
            ).add(binding.call_span)
        call_syntax_by_module_id = {
            module_id: self._copy_call_arguments(
                self._input_by_module_id[module_id],
                frozenset(selected_spans),
            )
            for module_id, selected_spans in sorted(
                selected_call_spans_by_module_id.items()
            )
        }
        seeds: list[InterproceduralTaintSeed] = []
        uncertainties: list[InterproceduralTaintUncertainty] = []
        for binding_id in self._selected_binding_ids:
            binding = self._binding_by_id[binding_id]
            binding_seeds, reason = self._seeds_for_binding(
                binding,
                call_syntax_by_module_id[binding.caller_module_id],
            )
            seeds.extend(binding_seeds)
            if reason is not None:
                uncertainties.append(self._uncertainty(binding, None, reason))
        if len(seeds) > MAX_INTERPROCEDURAL_TAINT_SEEDS:
            raise VerifierResourceLimitError(
                "Python interprocedural taint seed budget exceeded.",
                f"Limit: {MAX_INTERPROCEDURAL_TAINT_SEEDS}.",
            )
        ordered_seeds = tuple(sorted(seeds, key=interprocedural_taint_seed_order_key))
        seeds_by_callee: dict[tuple[str, str], list[InterproceduralTaintSeed]] = {}
        for seed in ordered_seeds:
            seeds_by_callee.setdefault(
                (seed.callee_module_id, seed.callee_definition_id), []
            ).append(seed)
        flows: list[InterproceduralTaintFlow] = []
        for key in sorted(seeds_by_callee):
            module_id, definition_id = key
            value = self._input_by_module_id[module_id]
            function_seeds = tuple(seeds_by_callee[key])
            data_flow = self._function_data_flow(value, definition_id)
            function_taint = next(
                item
                for item in value.taint.functions
                if item.definition_id == definition_id
            )
            if data_flow.completeness is not DataFlowCompleteness.COMPLETE:
                uncertainties.extend(
                    self._uncertainty(
                        self._binding_by_id[seed.binding_id],
                        seed.seed_id,
                        "python.callee_data_flow_partial",
                    )
                    for seed in function_seeds
                )
                continue
            if function_taint.completeness is not TaintCompleteness.COMPLETE:
                uncertainties.extend(
                    self._uncertainty(
                        self._binding_by_id[seed.binding_id],
                        seed.seed_id,
                        "python.callee_function_taint_partial",
                    )
                    for seed in function_seeds
                )
                continue
            flows.extend(self._flows_for_function(value, data_flow, function_seeds))
            if len(flows) > MAX_INTERPROCEDURAL_TAINT_FLOWS:
                raise VerifierResourceLimitError(
                    "Python interprocedural taint flow budget exceeded.",
                    f"Limit: {MAX_INTERPROCEDURAL_TAINT_FLOWS}.",
                )
        ordered_flows = tuple(
            sorted(set(flows), key=interprocedural_taint_flow_order_key)
        )
        ordered_uncertainties = tuple(
            sorted(
                set(uncertainties),
                key=interprocedural_taint_uncertainty_order_key,
            )
        )
        if len(ordered_uncertainties) > MAX_INTERPROCEDURAL_TAINT_UNCERTAINTIES:
            raise VerifierResourceLimitError(
                "Python interprocedural taint uncertainty budget exceeded.",
                f"Limit: {MAX_INTERPROCEDURAL_TAINT_UNCERTAINTIES}.",
            )
        result = ProjectInterproceduralTaint(
            interprocedural_taint_schema_version=(INTERPROCEDURAL_TAINT_SCHEMA_VERSION),
            result_id="",
            language_id=LanguageId.PYTHON,
            interprocedural_flow_id=self._neutral_flow.result_id,
            call_graph_sha256=call_graph_sha256(
                self._graph,
                tuple(value.module_input for value in self._inputs),
            ),
            policy_id=self._policy.policy_id,
            policy_version=self._policy.policy_version,
            policy_sha256=taint_policy_sha256(self._policy),
            selected_binding_ids=self._selected_binding_ids,
            completeness=(
                InterproceduralTaintCompleteness.PARTIAL
                if ordered_uncertainties
                else InterproceduralTaintCompleteness.COMPLETE
            ),
            limitations=INTERPROCEDURAL_TAINT_LIMITATIONS,
            seeds=ordered_seeds,
            flows=ordered_flows,
            uncertainties=ordered_uncertainties,
        )
        return replace(result, result_id=project_interprocedural_taint_id(result))

    def _copy_call_arguments(
        self,
        value: InterproceduralTaintModuleInput,
        selected_call_spans: frozenset[SourceSpan],
    ) -> dict[SourceSpan, PythonInterproceduralTaintCallArguments]:
        snapshot = value.module_input.snapshot
        parser_call_spans = {
            call.span for call in value.module_input.module.parsed_module.calls
        }
        tree = parse_valid_python_tree(
            snapshot.content,
            snapshot.path,
            load_python_language(),
        )
        copied: dict[SourceSpan, PythonInterproceduralTaintCallArguments] = {}
        pending = [tree.root_node]
        node_count = 0
        while pending:
            node = pending.pop()
            node_count += 1
            if node_count > MAX_PYTHON_SYNTAX_NODES_PER_MODULE:
                raise VerifierResourceLimitError(
                    "Python interprocedural taint syntax-node budget exceeded.",
                    f"Limit: {MAX_PYTHON_SYNTAX_NODES_PER_MODULE}.",
                )
            if node.type == "call":
                span = source_span_from_node(node)
                if span not in parser_call_spans:
                    raise VerifierContractError(
                        "Python bridge call does not match parser IR.",
                        f"Module: {value.module_input.module.module_id}.",
                    )
                if span not in selected_call_spans:
                    pending.extend(reversed(node.named_children))
                    continue
                arguments = node.child_by_field_name("arguments")
                if arguments is None:
                    raise VerifierContractError(
                        "Pinned Python grammar omitted call arguments."
                    )
                if len(arguments.named_children) > MAX_PYTHON_ARGUMENTS_PER_CALL:
                    raise VerifierResourceLimitError(
                        "Python interprocedural taint call-argument budget exceeded.",
                        f"Limit: {MAX_PYTHON_ARGUMENTS_PER_CALL}.",
                    )
                value_spans: list[SourceSpan] = []
                for argument in arguments.named_children:
                    value_node = (
                        argument.child_by_field_name("value")
                        if argument.type == "keyword_argument"
                        else argument
                    )
                    if value_node is None:
                        raise VerifierContractError(
                            "Pinned Python grammar omitted keyword argument value."
                        )
                    value_spans.append(source_span_from_node(value_node))
                copied[span] = PythonInterproceduralTaintCallArguments(
                    call_span=span,
                    argument_value_spans=tuple(value_spans),
                )
            pending.extend(reversed(node.named_children))
        if frozenset(copied) != selected_call_spans:
            raise VerifierContractError(
                "Python bridge selected-call coverage changed from M13.1 evidence.",
                f"Module: {value.module_input.module.module_id}.",
            )
        return copied

    def _seeds_for_binding(
        self,
        binding: CallArgumentBinding,
        call_syntax: dict[SourceSpan, PythonInterproceduralTaintCallArguments],
    ) -> tuple[tuple[InterproceduralTaintSeed, ...], str | None]:
        if binding.caller_definition_id is None:
            return (), "python.module_level_caller_taint_unsupported"
        caller = self._input_by_module_id[binding.caller_module_id]
        caller_taint = next(
            (
                value
                for value in caller.taint.functions
                if value.definition_id == binding.caller_definition_id
            ),
            None,
        )
        if caller_taint is None:
            raise VerifierContractError(
                "Selected binding caller is absent from local taint."
            )
        if caller_taint.completeness is not TaintCompleteness.COMPLETE:
            return (), "python.caller_function_taint_partial"
        copied_call = call_syntax.get(binding.call_span)
        if copied_call is None:
            raise VerifierContractError(
                "Selected binding has no copied Python call arguments."
            )
        matching_indices = tuple(
            index
            for index, span in enumerate(copied_call.argument_value_spans)
            if span == binding.argument_span
        )
        if len(matching_indices) != 1:
            raise VerifierContractError(
                "Selected binding argument cannot be mapped to one raw argument index.",
                f"Binding: {binding.binding_id}.",
            )
        argument_index = matching_indices[0]
        edge = self._edge_by_id[binding.call_edge_id]
        upstream_flows = tuple(
            value
            for value in caller_taint.flows
            if value.sink_span == binding.call_span
            and value.sink_target_path == edge.call.target_path
            and value.sink_argument_index == argument_index
        )
        callee = self._input_by_module_id[binding.callee_module_id]
        callee_data_flow = self._function_data_flow(
            callee,
            binding.callee_definition_id,
        )
        parameters = tuple(
            value
            for value in callee_data_flow.definitions
            if value.kind is DefinitionKind.PARAMETER
            and value.name == binding.parameter_name
            and value.span == binding.parameter_span
        )
        if len(parameters) != 1:
            raise VerifierContractError(
                "Selected binding parameter does not match one Data Flow definition.",
                f"Binding: {binding.binding_id}.",
            )
        parameter = parameters[0]
        seeds: list[InterproceduralTaintSeed] = []
        for upstream in upstream_flows:
            seed = InterproceduralTaintSeed(
                seed_id="",
                binding_id=binding.binding_id,
                call_edge_id=binding.call_edge_id,
                call_site_id=binding.call_site_id,
                upstream_taint_flow_id=upstream.flow_id,
                caller_module_id=binding.caller_module_id,
                caller_definition_id=binding.caller_definition_id,
                caller_source_sha256=binding.caller_source_sha256,
                source_target_path=upstream.source_target_path,
                source_span=upstream.source_span,
                caller_definition_chain=upstream.definition_chain,
                caller_sink_argument_index=argument_index,
                callee_module_id=binding.callee_module_id,
                callee_definition_id=binding.callee_definition_id,
                callee_source_sha256=binding.callee_source_sha256,
                parameter_id=binding.parameter_id,
                parameter_name=binding.parameter_name,
                parameter_span=binding.parameter_span,
                parameter_definition_id=parameter.definition_id,
            )
            seeds.append(replace(seed, seed_id=interprocedural_taint_seed_id(seed)))
        return tuple(seeds), None

    def _function_data_flow(
        self,
        value: InterproceduralTaintModuleInput,
        definition_id: str,
    ) -> FunctionDataFlow:
        result = next(
            (
                function
                for function in value.data_flow.functions
                if function.definition_id == definition_id
            ),
            None,
        )
        if result is None:
            raise VerifierContractError(
                "Selected callee is absent from reusable Data Flow.",
                f"Definition: {definition_id}.",
            )
        return result

    def _flows_for_function(
        self,
        value: InterproceduralTaintModuleInput,
        data_flow: FunctionDataFlow,
        seeds: tuple[InterproceduralTaintSeed, ...],
    ) -> tuple[InterproceduralTaintFlow, ...]:
        snapshot = value.module_input.snapshot
        tree = parse_valid_python_tree(
            snapshot.content,
            snapshot.path,
            load_python_language(),
        )
        function_node_by_span = {
            (node.start_byte, node.end_byte): node
            for node in python_function_nodes(tree.root_node)
        }
        function_node = function_node_by_span.get(
            (data_flow.span.start_byte, data_flow.span.end_byte)
        )
        if function_node is None:
            raise TaintAnalysisError(
                "Seeded Data Flow function has no matching Python syntax node.",
                f"Definition: {data_flow.definition_id}.",
            )
        sink_targets = frozenset(self._policy.sink_call_targets)
        sink_calls = tuple(
            sorted(
                (
                    call
                    for call in value.module_input.module.parsed_module.calls
                    if call.execution_kind is CallExecutionKind.RUNTIME
                    and call.scope.kind is ScopeOwnershipKind.DEFINITION
                    and call.scope.definition_id == data_flow.definition_id
                    and call.target_path in sink_targets
                ),
                key=python_taint_call_order_key,
            )
        )
        relevant_spans = frozenset(call.span for call in sink_calls)
        function_graph = next(
            item
            for item in value.cfg.functions
            if item.definition_id == data_flow.definition_id
        )
        syntax = extract_python_taint_syntax_facts(
            function_node,
            function_graph,
            relevant_spans,
        )
        if frozenset(item.call_span for item in syntax.calls) != relevant_spans:
            raise TaintAnalysisError(
                "Parser IR sinks do not match live Python bridge syntax.",
                f"Definition: {data_flow.definition_id}.",
            )
        definition_paths = solve_python_seeded_taint_definition_paths(
            data_flow,
            syntax,
            seeds,
        )
        return build_python_seeded_taint_flows(
            data_flow,
            syntax,
            sink_calls,
            definition_paths,
            seeds,
            python_taint_reachable_cfg_node_ids(function_graph),
        )

    def _uncertainty(
        self,
        binding: CallArgumentBinding,
        seed_id: str | None,
        reason: str,
    ) -> InterproceduralTaintUncertainty:
        return InterproceduralTaintUncertainty(
            binding_id=binding.binding_id,
            seed_id=seed_id,
            call_edge_id=binding.call_edge_id,
            caller_module_id=binding.caller_module_id,
            caller_definition_id=binding.caller_definition_id,
            callee_module_id=binding.callee_module_id,
            callee_definition_id=binding.callee_definition_id,
            reason=reason,
        )
