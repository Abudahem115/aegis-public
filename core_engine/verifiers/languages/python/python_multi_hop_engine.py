"""Bounded Python implementation of multi-hop interprocedural taint analysis."""

from bisect import bisect_left
from collections import deque

from ....exceptions import TaintAnalysisError
from ....parsers import CallExecutionKind, CallReference, ScopeOwnershipKind, SourceSpan
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.source_span_is_within import source_span_is_within
from ...cfg import FunctionCFG
from ...data_flow import (
    DataFlowCompleteness,
    DefinitionKind,
    FunctionDataFlow,
    VariableDefinition,
)
from ...data_flow.variable_definition_order_key import variable_definition_order_key
from ...data_flow.variable_use_order_key import variable_use_order_key
from ...interprocedural import (
    MODULE_SCOPE_DEFINITION_ID,
    CallArgumentBinding,
    InterproceduralFlow,
)
from ...interprocedural_multihop import (
    MAX_CYCLE_RECORDS_PER_PROJECT,
    MAX_EDGES_VISITED_PER_PROJECT,
    MAX_INITIAL_SEEDS_PER_PROJECT,
    MAX_INTERPROCEDURAL_DEPTH,
    MAX_MULTI_HOP_STATES_PER_PROJECT,
    MULTI_HOP_LIMITATIONS,
    InterproceduralCallChain,
    InterproceduralDirection,
    InterproceduralHop,
    MultiHopCompleteness,
    MultiHopCycleEvidence,
    MultiHopFlow,
    MultiHopIntrinsicReason,
    MultiHopState,
    ProjectMultiHopTaint,
    interprocedural_call_chain_id,
    interprocedural_hop_id,
    multi_hop_cycle_evidence_id,
    multi_hop_cycle_evidence_order_key,
    multi_hop_flow_id,
    multi_hop_flow_order_key,
    multi_hop_state_id,
    project_multi_hop_taint_id,
    validate_project_multi_hop_taint,
)
from ...interprocedural_multihop.multi_hop_flow_terminal_seed_span_order_key import (
    multi_hop_flow_terminal_seed_span_order_key,
)
from ...interprocedural_return import ProjectReturnBindings, ReturnBinding
from ...interprocedural_return_taint import (
    InterproceduralReturnTaintCompleteness,
    ProjectInterproceduralReturnTaint,
)
from ...interprocedural_taint import (
    InterproceduralTaintModuleInput,
    ProjectInterproceduralTaint,
)
from ...semantic_readiness import ModuleSemanticReadiness, SemanticReadinessCompleteness
from ...taint import TaintPolicy, taint_policy_sha256
from .extract_python_taint_syntax_facts import extract_python_taint_syntax_facts
from .python_function_nodes import python_function_nodes
from .python_module_level_source_resolution import (
    PythonModuleLevelSourceResolution,
)
from .python_taint_call_order_key import python_taint_call_order_key
from .python_taint_syntax_facts import PythonTaintSyntaxFacts
from .resolve_python_module_level_sources import resolve_python_module_level_sources


class PythonMultiHopEngine:
    """Bounded multi-hop interprocedural analysis engine for Python."""

    def __init__(
        self,
        inputs: tuple[InterproceduralTaintModuleInput, ...],
        caller_taint: ProjectInterproceduralTaint,
        return_bindings: ProjectReturnBindings,
        return_taint: ProjectInterproceduralReturnTaint,
        interprocedural_flows: InterproceduralFlow,
        readiness_map: dict[str, ModuleSemanticReadiness],
        policy: TaintPolicy,
    ) -> None:
        self._inputs = inputs
        self._caller_taint = caller_taint
        self._return_bindings = return_bindings
        self._return_taint = return_taint
        self._interprocedural_flows = interprocedural_flows
        self._readiness_map = readiness_map
        self._policy = policy
        self._policy_sha = taint_policy_sha256(policy)

        self._inputs_by_module = {
            inp.module_input.module.module_id: inp for inp in inputs
        }

        self._bindings_by_caller: dict[tuple[str, str], list[CallArgumentBinding]] = {}
        self._bindings_by_id: dict[str, CallArgumentBinding] = {}
        for b in interprocedural_flows.bindings:
            self._bindings_by_id[b.binding_id] = b
            if b.caller_definition_id is not None:
                self._bindings_by_caller.setdefault(
                    (b.caller_module_id, b.caller_definition_id), []
                ).append(b)

        module_bindings_by_module_id: dict[str, list[CallArgumentBinding]] = {}
        for binding in interprocedural_flows.bindings:
            if binding.caller_definition_id is None:
                module_bindings_by_module_id.setdefault(
                    binding.caller_module_id, []
                ).append(binding)
        self._module_source_resolution_by_binding_id: dict[
            str, PythonModuleLevelSourceResolution
        ] = {}
        for module_id in sorted(module_bindings_by_module_id):
            module_input = self._inputs_by_module.get(module_id)
            if module_input is None:
                continue
            for resolution in resolve_python_module_level_sources(
                module_input,
                tuple(module_bindings_by_module_id[module_id]),
                policy,
            ):
                self._module_source_resolution_by_binding_id[resolution.binding_id] = (
                    resolution
                )

        self._returns_by_callee: dict[tuple[str, str], list[ReturnBinding]] = {}
        self._return_bindings_by_id: dict[str, ReturnBinding] = {}
        for rb in return_bindings.bindings:
            self._return_bindings_by_id[rb.binding_id] = rb
            self._returns_by_callee.setdefault(
                (rb.callee_module_id, rb.callee_definition_id), []
            ).append(rb)

        self._fn_readiness: dict[
            tuple[str, str],
            tuple[SemanticReadinessCompleteness, tuple[str, ...], str],
        ] = {}
        for mod_id, mod_read in readiness_map.items():
            for fn in mod_read.functions:
                self._fn_readiness[(mod_id, fn.definition_id)] = (
                    fn.completeness,
                    fn.uncertainty_reasons,
                    fn.readiness_id,
                )

    def run(self) -> ProjectMultiHopTaint:
        """Execute bounded multi-hop interprocedural worklist."""

        flows: list[MultiHopFlow] = []
        cycles: list[MultiHopCycleEvidence] = []
        seen_cycles: set[tuple[str, str, str]] = set()
        intrinsic_reasons: set[MultiHopIntrinsicReason] = set()
        semantic_reasons: set[str] = set()
        project_partial = False

        if (
            self._return_taint.completeness
            is not InterproceduralReturnTaintCompleteness.COMPLETE
        ):
            project_partial = True

        worklist: deque[MultiHopState] = deque()
        visited_memo: dict[tuple[str, str, str, str, str, str, str], MultiHopState] = {}
        initial_seed_count = 0
        edges_visited = 0
        resolved_module_level_binding_ids: set[str] = set()

        # -------------------------------------------------------------
        # 1. Bootstrap direct-source-argument seeds at module-level call
        #    sites. M13.2 structurally declines module-level callers
        #    (no function-scope caller Taint exists to seed from), so this
        #    layer independently recognizes the common case where the raw
        #    argument expression is itself a policy source call.
        # -------------------------------------------------------------
        for binding in sorted(
            self._bindings_by_id.values(), key=lambda b: b.binding_id
        ):
            if binding.caller_definition_id is not None:
                continue
            if initial_seed_count >= MAX_INITIAL_SEEDS_PER_PROJECT:
                project_partial = True
                intrinsic_reasons.add(
                    MultiHopIntrinsicReason.INTERPROCEDURAL_RESOURCE_LIMIT
                )
                break
            resolution = self._module_source_resolution_by_binding_id.get(
                binding.binding_id
            )
            if resolution is None:
                raise TaintAnalysisError(
                    "Module-level binding has no source-resolution result.",
                    f"Binding: {binding.binding_id}.",
                )
            if resolution.ambiguous:
                project_partial = True
                intrinsic_reasons.add(
                    MultiHopIntrinsicReason.MODULE_LEVEL_SOURCE_AMBIGUITY
                )
                continue
            source_call = resolution.source_call
            if source_call is None:
                continue
            parameter_id = self._callee_parameter_definition_id(
                binding.callee_module_id,
                binding.callee_definition_id,
                binding.parameter_name,
                binding.parameter_span,
            )
            if parameter_id is None:
                continue
            initial_seed_count += 1
            resolved_module_level_binding_ids.add(binding.binding_id)

            hop_id = interprocedural_hop_id(
                binding.caller_module_id,
                MODULE_SCOPE_DEFINITION_ID,
                binding.callee_module_id,
                binding.callee_definition_id,
                InterproceduralDirection.CALLER_TO_CALLEE,
                binding.call_span,
            )
            hop = InterproceduralHop(
                hop_id=hop_id,
                from_module_id=binding.caller_module_id,
                from_definition_id=MODULE_SCOPE_DEFINITION_ID,
                to_module_id=binding.callee_module_id,
                to_definition_id=binding.callee_definition_id,
                direction=InterproceduralDirection.CALLER_TO_CALLEE,
                call_site_span=binding.call_span,
            )
            chain = InterproceduralCallChain(
                chain_id=interprocedural_call_chain_id((hop,), 1),
                hops=(hop,),
                hop_count=1,
            )
            seed_signature = f"bootstrap:{binding.binding_id}"
            worklist.append(
                self._initial_state(
                    module_id=binding.callee_module_id,
                    definition_id=binding.callee_definition_id,
                    seed_signature=seed_signature,
                    direction=InterproceduralDirection.CALLER_TO_CALLEE,
                    chain=chain,
                    origin_module_id=binding.caller_module_id,
                    origin_definition_id=MODULE_SCOPE_DEFINITION_ID,
                    origin_source_span=source_call.span,
                    origin_source_target_path=source_call.target_path or (),
                    seed_definition_ids=(parameter_id,),
                    direct_taint_spans=(),
                    semantic_reasons_sink=semantic_reasons,
                )
            )
            if worklist[-1].completeness is MultiHopCompleteness.PARTIAL:
                project_partial = True

        # -------------------------------------------------------------
        # 1b. Bootstrap function-local source seeds at in-function call
        #     sites. M13.2 seeds a callee only from caller Taint flows that
        #     end at a policy sink, and a call to a project function is never
        #     one, so `v = input(); helper(v)` inside a function reached no
        #     callee at all. This is the same bootstrap as step 1 with the
        #     caller's own reaching definitions in place of the module-level
        #     resolver: a source call in the caller whose value reaches the
        #     bound argument seeds the callee parameter. A caller whose Data
        #     Flow is partial seeds nothing and leaves the project partial.
        # -------------------------------------------------------------
        m13_seeded_binding_ids = frozenset(
            seed.binding_id for seed in self._caller_taint.seeds
        )
        for (caller_module_id, caller_definition_id), caller_bindings in sorted(
            self._bindings_by_caller.items()
        ):
            if all(b.binding_id in m13_seeded_binding_ids for b in caller_bindings):
                continue
            source_calls = self._source_calls(caller_module_id, caller_definition_id)
            if not source_calls:
                continue
            caller_flow = self._function_data_flow(
                caller_module_id, caller_definition_id
            )
            caller_cfg = self._function_cfg(caller_module_id, caller_definition_id)
            if caller_flow is None or caller_cfg is None:
                continue
            if caller_flow.completeness is not DataFlowCompleteness.COMPLETE:
                project_partial = True
                intrinsic_reasons.add(
                    MultiHopIntrinsicReason.FUNCTION_LOCAL_SOURCE_DATA_FLOW_PARTIAL
                )
                continue
            caller_syntax = self._function_syntax(
                caller_module_id,
                caller_flow,
                caller_cfg,
                frozenset(
                    call.span
                    for call in self._sink_calls(caller_module_id, caller_definition_id)
                ),
            )
            caller_reaching = self._reaching_by_use(caller_flow)
            for source_call in source_calls:
                direct = (source_call.span,)
                reached = self._definition_reach(
                    caller_flow, caller_syntax, caller_reaching, frozenset(), direct
                )
                for binding in sorted(caller_bindings, key=lambda b: b.binding_id):
                    if binding.binding_id in m13_seeded_binding_ids:
                        continue
                    if not self._span_reach(
                        caller_flow,
                        caller_reaching,
                        reached,
                        direct,
                        binding.argument_span,
                    ):
                        continue
                    parameter_id = self._callee_parameter_definition_id(
                        binding.callee_module_id,
                        binding.callee_definition_id,
                        binding.parameter_name,
                        binding.parameter_span,
                    )
                    if parameter_id is None:
                        continue
                    if initial_seed_count >= MAX_INITIAL_SEEDS_PER_PROJECT:
                        project_partial = True
                        intrinsic_reasons.add(
                            MultiHopIntrinsicReason.INTERPROCEDURAL_RESOURCE_LIMIT
                        )
                        break
                    initial_seed_count += 1
                    hop = InterproceduralHop(
                        hop_id=interprocedural_hop_id(
                            caller_module_id,
                            caller_definition_id,
                            binding.callee_module_id,
                            binding.callee_definition_id,
                            InterproceduralDirection.CALLER_TO_CALLEE,
                            binding.call_span,
                        ),
                        from_module_id=caller_module_id,
                        from_definition_id=caller_definition_id,
                        to_module_id=binding.callee_module_id,
                        to_definition_id=binding.callee_definition_id,
                        direction=InterproceduralDirection.CALLER_TO_CALLEE,
                        call_site_span=binding.call_span,
                    )
                    chain = InterproceduralCallChain(
                        chain_id=interprocedural_call_chain_id((hop,), 1),
                        hops=(hop,),
                        hop_count=1,
                    )
                    worklist.append(
                        self._initial_state(
                            module_id=binding.callee_module_id,
                            definition_id=binding.callee_definition_id,
                            seed_signature=(
                                f"function-source:{binding.binding_id}:"
                                f"{source_call.span.start_byte}"
                            ),
                            direction=InterproceduralDirection.CALLER_TO_CALLEE,
                            chain=chain,
                            origin_module_id=caller_module_id,
                            origin_definition_id=caller_definition_id,
                            origin_source_span=source_call.span,
                            origin_source_target_path=source_call.target_path or (),
                            seed_definition_ids=(parameter_id,),
                            direct_taint_spans=(),
                            semantic_reasons_sink=semantic_reasons,
                        )
                    )
                    if worklist[-1].completeness is MultiHopCompleteness.PARTIAL:
                        project_partial = True

        # M13.2's own "module-level caller" uncertainty is superseded by the
        # bootstrap above for every binding it actually resolved; any other
        # M13.2 uncertainty (partial caller/callee Taint, etc.) still counts.
        for uncertainty in self._caller_taint.uncertainties:
            if (
                uncertainty.reason == "python.module_level_caller_taint_unsupported"
                and uncertainty.binding_id in resolved_module_level_binding_ids
            ):
                continue
            project_partial = True
            break

        # -------------------------------------------------------------
        # 2. Ingest forward seeds from M13.2 (CALLER_TO_CALLEE)
        # -------------------------------------------------------------
        for seed in self._caller_taint.seeds:
            if initial_seed_count >= MAX_INITIAL_SEEDS_PER_PROJECT:
                project_partial = True
                intrinsic_reasons.add(
                    MultiHopIntrinsicReason.INTERPROCEDURAL_RESOURCE_LIMIT
                )
                break
            initial_seed_count += 1

            b = self._bindings_by_id.get(seed.binding_id)
            call_span = b.call_span if b is not None else seed.parameter_span
            hop_id = interprocedural_hop_id(
                seed.caller_module_id,
                seed.caller_definition_id,
                seed.callee_module_id,
                seed.callee_definition_id,
                InterproceduralDirection.CALLER_TO_CALLEE,
                call_span,
            )
            hop = InterproceduralHop(
                hop_id=hop_id,
                from_module_id=seed.caller_module_id,
                from_definition_id=seed.caller_definition_id,
                to_module_id=seed.callee_module_id,
                to_definition_id=seed.callee_definition_id,
                direction=InterproceduralDirection.CALLER_TO_CALLEE,
                call_site_span=call_span,
            )
            chain = InterproceduralCallChain(
                chain_id=interprocedural_call_chain_id((hop,), 1),
                hops=(hop,),
                hop_count=1,
            )
            parameter_id = self._callee_parameter_definition_id(
                seed.callee_module_id,
                seed.callee_definition_id,
                seed.parameter_name,
                seed.parameter_span,
            )
            worklist.append(
                self._initial_state(
                    module_id=seed.callee_module_id,
                    definition_id=seed.callee_definition_id,
                    seed_signature=seed.seed_id,
                    direction=InterproceduralDirection.CALLER_TO_CALLEE,
                    chain=chain,
                    origin_module_id=seed.caller_module_id,
                    origin_definition_id=seed.caller_definition_id,
                    origin_source_span=seed.source_span,
                    origin_source_target_path=seed.source_target_path,
                    seed_definition_ids=((parameter_id,) if parameter_id else ()),
                    direct_taint_spans=(),
                    semantic_reasons_sink=semantic_reasons,
                )
            )
            if worklist[-1].completeness is MultiHopCompleteness.PARTIAL:
                project_partial = True

        # -------------------------------------------------------------
        # 3. Ingest return seeds from M14 (CALLEE_TO_CALLER)
        # -------------------------------------------------------------
        for r_seed in self._return_taint.seeds:
            if initial_seed_count >= MAX_INITIAL_SEEDS_PER_PROJECT:
                project_partial = True
                intrinsic_reasons.add(
                    MultiHopIntrinsicReason.INTERPROCEDURAL_RESOURCE_LIMIT
                )
                break

            rb = self._return_bindings_by_id.get(r_seed.return_binding_id)
            if rb is None or rb.returned_expression_span is None:
                continue
            source_call = self._origin_source_call_for_return_seed(
                rb.callee_module_id,
                rb.callee_definition_id,
                rb.returned_expression_span,
            )
            if source_call is None:
                continue
            initial_seed_count += 1

            hop_id = interprocedural_hop_id(
                rb.callee_module_id,
                rb.callee_definition_id,
                rb.caller_module_id,
                rb.caller_definition_id,
                InterproceduralDirection.CALLEE_TO_CALLER,
                rb.call_span,
            )
            hop = InterproceduralHop(
                hop_id=hop_id,
                from_module_id=rb.callee_module_id,
                from_definition_id=rb.callee_definition_id,
                to_module_id=rb.caller_module_id,
                to_definition_id=rb.caller_definition_id,
                direction=InterproceduralDirection.CALLEE_TO_CALLER,
                call_site_span=rb.call_span,
            )
            chain = InterproceduralCallChain(
                chain_id=interprocedural_call_chain_id((hop,), 1),
                hops=(hop,),
                hop_count=1,
            )
            worklist.append(
                self._initial_state(
                    module_id=rb.caller_module_id,
                    definition_id=rb.caller_definition_id,
                    seed_signature=r_seed.seed_id,
                    direction=InterproceduralDirection.CALLEE_TO_CALLER,
                    chain=chain,
                    origin_module_id=rb.callee_module_id,
                    origin_definition_id=rb.callee_definition_id,
                    origin_source_span=source_call.span,
                    origin_source_target_path=source_call.target_path or (),
                    seed_definition_ids=(),
                    direct_taint_spans=(rb.call_span,),
                    semantic_reasons_sink=semantic_reasons,
                )
            )
            if worklist[-1].completeness is MultiHopCompleteness.PARTIAL:
                project_partial = True

        # -------------------------------------------------------------
        # 4. Worklist iteration
        # -------------------------------------------------------------
        total_states_processed = 0

        while worklist:
            if total_states_processed >= MAX_MULTI_HOP_STATES_PER_PROJECT:
                project_partial = True
                intrinsic_reasons.add(
                    MultiHopIntrinsicReason.INTERPROCEDURAL_RESOURCE_LIMIT
                )
                break
            total_states_processed += 1

            curr = worklist.popleft()
            memo_key = (
                curr.current_module_id,
                curr.current_definition_id,
                curr.seed_signature,
                curr.direction.value,
                curr.readiness_id,
                curr.analysis_context_digest,
                curr.policy_version,
            )
            if memo_key in visited_memo:
                prev = visited_memo[memo_key]
                if (
                    prev.hop_count <= curr.hop_count
                    and prev.completeness == curr.completeness
                ):
                    continue
            visited_memo[memo_key] = curr

            data_flow = self._function_data_flow(
                curr.current_module_id, curr.current_definition_id
            )
            cfg_function = self._function_cfg(
                curr.current_module_id, curr.current_definition_id
            )
            if data_flow is None or cfg_function is None:
                continue

            sink_calls = self._sink_calls(
                curr.current_module_id, curr.current_definition_id
            )
            sink_spans = frozenset(call.span for call in sink_calls)
            syntax = self._function_syntax(
                curr.current_module_id, data_flow, cfg_function, sink_spans
            )
            reaching_by_use = self._reaching_by_use(data_flow)
            direct_spans = curr.direct_taint_spans
            tainted_definitions = self._definition_reach(
                data_flow,
                syntax,
                reaching_by_use,
                frozenset(curr.seed_definition_ids),
                direct_spans,
            )

            # ---------------------------------------------------------
            # Check whether this function reaches a configured sink.
            # ---------------------------------------------------------
            call_facts_by_span = {call.call_span: call for call in syntax.calls}
            for sink in sink_calls:
                call_fact = call_facts_by_span.get(sink.span)
                if call_fact is None:
                    raise TaintAnalysisError(
                        "Multi-hop sink call has no copied Python bridge arguments.",
                        f"Call starts at byte {sink.span.start_byte}.",
                    )
                for argument_index, argument_span in enumerate(
                    call_fact.argument_spans
                ):
                    if not self._span_reach(
                        data_flow,
                        reaching_by_use,
                        tainted_definitions,
                        direct_spans,
                        argument_span,
                    ):
                        continue
                    terminal_seed_definition_ids = tuple(
                        sorted(set(curr.seed_definition_ids))
                    )
                    terminal_seed_spans = tuple(
                        sorted(
                            set(curr.direct_taint_spans),
                            key=multi_hop_flow_terminal_seed_span_order_key,
                        )
                    )
                    f_id = multi_hop_flow_id(
                        curr.origin_module_id,
                        curr.origin_definition_id,
                        curr.origin_source_span,
                        curr.origin_source_target_path,
                        curr.current_module_id,
                        curr.current_definition_id,
                        sink.span,
                        sink.target_path or (),
                        argument_index,
                        terminal_seed_definition_ids,
                        terminal_seed_spans,
                        curr.call_chain,
                        curr.completeness,
                        curr.intrinsic_uncertainty_reasons,
                        curr.semantic_uncertainty_reasons,
                        (curr.seed_signature,),
                    )
                    flows.append(
                        MultiHopFlow(
                            flow_id=f_id,
                            source_module_id=curr.origin_module_id,
                            source_definition_id=curr.origin_definition_id,
                            source_span=curr.origin_source_span,
                            source_target_path=curr.origin_source_target_path,
                            sink_module_id=curr.current_module_id,
                            sink_definition_id=curr.current_definition_id,
                            sink_span=sink.span,
                            sink_target_path=sink.target_path or (),
                            sink_argument_index=argument_index,
                            terminal_seed_definition_ids=terminal_seed_definition_ids,
                            terminal_seed_spans=terminal_seed_spans,
                            call_chain=curr.call_chain,
                            completeness=curr.completeness,
                            intrinsic_uncertainty_reasons=curr.intrinsic_uncertainty_reasons,
                            semantic_uncertainty_reasons=curr.semantic_uncertainty_reasons,
                            evidence_chain=(curr.seed_signature,),
                        )
                    )

            # ---------------------------------------------------------
            # Continue forward through outgoing calls actually reached
            # by this state's tainted evidence (CALLER_TO_CALLEE).
            # ---------------------------------------------------------
            outgoing_bindings = self._bindings_by_caller.get(
                (curr.current_module_id, curr.current_definition_id), []
            )
            for b in outgoing_bindings:
                if not self._span_reach(
                    data_flow,
                    reaching_by_use,
                    tainted_definitions,
                    direct_spans,
                    b.argument_span,
                ):
                    continue
                edges_visited += 1
                if edges_visited > MAX_EDGES_VISITED_PER_PROJECT:
                    project_partial = True
                    intrinsic_reasons.add(
                        MultiHopIntrinsicReason.INTERPROCEDURAL_RESOURCE_LIMIT
                    )
                    break

                target_module_id = b.callee_module_id
                target_def_id = b.callee_definition_id

                if self._record_recursion_or_cycle(
                    curr,
                    target_module_id,
                    target_def_id,
                    "direct",
                    "cycle",
                    seen_cycles,
                    cycles,
                    intrinsic_reasons,
                ):
                    project_partial = True
                    continue

                if curr.hop_count >= MAX_INTERPROCEDURAL_DEPTH:
                    project_partial = True
                    intrinsic_reasons.add(
                        MultiHopIntrinsicReason.INTERPROCEDURAL_DEPTH_LIMIT
                    )
                    continue

                new_hop_id = interprocedural_hop_id(
                    curr.current_module_id,
                    curr.current_definition_id,
                    target_module_id,
                    target_def_id,
                    InterproceduralDirection.CALLER_TO_CALLEE,
                    b.call_span,
                )
                new_hop = InterproceduralHop(
                    hop_id=new_hop_id,
                    from_module_id=curr.current_module_id,
                    from_definition_id=curr.current_definition_id,
                    to_module_id=target_module_id,
                    to_definition_id=target_def_id,
                    direction=InterproceduralDirection.CALLER_TO_CALLEE,
                    call_site_span=b.call_span,
                )
                new_chain_hops = (*curr.call_chain.hops, new_hop)
                new_chain = InterproceduralCallChain(
                    chain_id=interprocedural_call_chain_id(
                        new_chain_hops, len(new_chain_hops)
                    ),
                    hops=new_chain_hops,
                    hop_count=len(new_chain_hops),
                )
                parameter_id = self._callee_parameter_definition_id(
                    target_module_id, target_def_id, b.parameter_name, b.parameter_span
                )
                new_state = self._chained_state(
                    curr,
                    module_id=target_module_id,
                    definition_id=target_def_id,
                    direction=InterproceduralDirection.CALLER_TO_CALLEE,
                    chain=new_chain,
                    seed_definition_ids=((parameter_id,) if parameter_id else ()),
                    direct_taint_spans=(),
                    semantic_reasons_sink=semantic_reasons,
                )
                if new_state.completeness is MultiHopCompleteness.PARTIAL:
                    project_partial = True
                worklist.append(new_state)

            # ---------------------------------------------------------
            # Continue backward through returns actually reached by
            # this state's tainted evidence (CALLEE_TO_CALLER).
            # ---------------------------------------------------------
            outgoing_returns = self._returns_by_callee.get(
                (curr.current_module_id, curr.current_definition_id), []
            )
            for rb in outgoing_returns:
                if rb.returned_expression_span is None:
                    continue
                if not self._span_reach(
                    data_flow,
                    reaching_by_use,
                    tainted_definitions,
                    direct_spans,
                    rb.returned_expression_span,
                ):
                    continue
                edges_visited += 1
                if edges_visited > MAX_EDGES_VISITED_PER_PROJECT:
                    project_partial = True
                    intrinsic_reasons.add(
                        MultiHopIntrinsicReason.INTERPROCEDURAL_RESOURCE_LIMIT
                    )
                    break

                target_module_id = rb.caller_module_id
                target_def_id = rb.caller_definition_id

                if self._record_recursion_or_cycle(
                    curr,
                    target_module_id,
                    target_def_id,
                    "direct_return",
                    "cycle_return",
                    seen_cycles,
                    cycles,
                    intrinsic_reasons,
                ):
                    project_partial = True
                    continue

                if curr.hop_count >= MAX_INTERPROCEDURAL_DEPTH:
                    project_partial = True
                    intrinsic_reasons.add(
                        MultiHopIntrinsicReason.INTERPROCEDURAL_DEPTH_LIMIT
                    )
                    continue

                new_hop_id = interprocedural_hop_id(
                    curr.current_module_id,
                    curr.current_definition_id,
                    target_module_id,
                    target_def_id,
                    InterproceduralDirection.CALLEE_TO_CALLER,
                    rb.call_span,
                )
                new_hop = InterproceduralHop(
                    hop_id=new_hop_id,
                    from_module_id=curr.current_module_id,
                    from_definition_id=curr.current_definition_id,
                    to_module_id=target_module_id,
                    to_definition_id=target_def_id,
                    direction=InterproceduralDirection.CALLEE_TO_CALLER,
                    call_site_span=rb.call_span,
                )
                new_chain_hops = (*curr.call_chain.hops, new_hop)
                new_chain = InterproceduralCallChain(
                    chain_id=interprocedural_call_chain_id(
                        new_chain_hops, len(new_chain_hops)
                    ),
                    hops=new_chain_hops,
                    hop_count=len(new_chain_hops),
                )
                new_state = self._chained_state(
                    curr,
                    module_id=target_module_id,
                    definition_id=target_def_id,
                    direction=InterproceduralDirection.CALLEE_TO_CALLER,
                    chain=new_chain,
                    seed_definition_ids=(),
                    direct_taint_spans=(rb.call_span,),
                    semantic_reasons_sink=semantic_reasons,
                )
                if new_state.completeness is MultiHopCompleteness.PARTIAL:
                    project_partial = True
                worklist.append(new_state)

        # -------------------------------------------------------------
        # 5. Final deduplication and assembly
        # -------------------------------------------------------------
        sorted_flows = tuple(sorted(set(flows), key=multi_hop_flow_order_key))
        sorted_cycles = tuple(
            sorted(set(cycles), key=multi_hop_cycle_evidence_order_key)
        )
        sorted_intrinsic = tuple(sorted(intrinsic_reasons, key=lambda x: x.value))
        sorted_semantic = tuple(sorted(semantic_reasons))

        if sorted_intrinsic or sorted_semantic:
            project_partial = True

        final_completeness = (
            MultiHopCompleteness.PARTIAL
            if project_partial
            else MultiHopCompleteness.COMPLETE
        )

        res_id = project_multi_hop_taint_id(
            "0.1.0",
            sorted_flows,
            sorted_cycles,
            final_completeness,
            sorted_intrinsic,
            sorted_semantic,
            self._policy_sha,
        )

        result = ProjectMultiHopTaint(
            schema_version="0.1.0",
            result_id=res_id,
            flows=sorted_flows,
            cycles=sorted_cycles,
            completeness=final_completeness,
            limitations=MULTI_HOP_LIMITATIONS,
            intrinsic_uncertainty_reasons=sorted_intrinsic,
            semantic_uncertainty_reasons=sorted_semantic,
            resource_policy_sha256=self._policy_sha,
        )

        validate_project_multi_hop_taint(result)
        return result

    # -----------------------------------------------------------------
    # State construction helpers
    # -----------------------------------------------------------------

    def _initial_state(
        self,
        module_id: str,
        definition_id: str,
        seed_signature: str,
        direction: InterproceduralDirection,
        chain: InterproceduralCallChain,
        origin_module_id: str,
        origin_definition_id: str,
        origin_source_span: SourceSpan,
        origin_source_target_path: tuple[str, ...],
        seed_definition_ids: tuple[str, ...],
        direct_taint_spans: tuple[SourceSpan, ...],
        semantic_reasons_sink: set[str],
    ) -> MultiHopState:
        read_info = self._fn_readiness.get(
            (module_id, definition_id),
            (SemanticReadinessCompleteness.COMPLETE, (), "clean"),
        )
        fn_comp, fn_reasons, read_id = read_info
        semantic_reasons_sink.update(fn_reasons)
        state_comp = (
            MultiHopCompleteness.PARTIAL
            if (fn_comp is not SemanticReadinessCompleteness.COMPLETE or fn_reasons)
            else MultiHopCompleteness.COMPLETE
        )
        state_id = multi_hop_state_id(
            module_id,
            definition_id,
            seed_signature,
            direction,
            chain,
            1,
            read_id,
            state_comp,
            (),
            fn_reasons,
            seed_signature,
            self._policy_sha,
            "0.1.0",
        )
        return MultiHopState(
            state_id=state_id,
            current_module_id=module_id,
            current_definition_id=definition_id,
            seed_signature=seed_signature,
            direction=direction,
            call_chain=chain,
            hop_count=1,
            readiness_id=read_id,
            completeness=state_comp,
            intrinsic_uncertainty_reasons=(),
            semantic_uncertainty_reasons=fn_reasons,
            source_provenance=seed_signature,
            analysis_context_digest=self._policy_sha,
            policy_version="0.1.0",
            origin_module_id=origin_module_id,
            origin_definition_id=origin_definition_id,
            origin_source_span=origin_source_span,
            origin_source_target_path=origin_source_target_path,
            seed_definition_ids=seed_definition_ids,
            direct_taint_spans=direct_taint_spans,
        )

    def _chained_state(
        self,
        curr: MultiHopState,
        module_id: str,
        definition_id: str,
        direction: InterproceduralDirection,
        chain: InterproceduralCallChain,
        seed_definition_ids: tuple[str, ...],
        direct_taint_spans: tuple[SourceSpan, ...],
        semantic_reasons_sink: set[str],
    ) -> MultiHopState:
        read_info = self._fn_readiness.get(
            (module_id, definition_id),
            (SemanticReadinessCompleteness.COMPLETE, (), "clean"),
        )
        fn_comp, fn_reasons, read_id = read_info
        semantic_reasons_sink.update(fn_reasons)
        combined_reasons = tuple(
            sorted(set((*curr.semantic_uncertainty_reasons, *fn_reasons)))
        )
        step_comp = (
            MultiHopCompleteness.PARTIAL
            if (
                curr.completeness is MultiHopCompleteness.PARTIAL
                or fn_comp is not SemanticReadinessCompleteness.COMPLETE
                or combined_reasons
            )
            else MultiHopCompleteness.COMPLETE
        )
        state_id = multi_hop_state_id(
            module_id,
            definition_id,
            curr.seed_signature,
            direction,
            chain,
            chain.hop_count,
            read_id,
            step_comp,
            curr.intrinsic_uncertainty_reasons,
            combined_reasons,
            curr.source_provenance,
            self._policy_sha,
            "0.1.0",
        )
        return MultiHopState(
            state_id=state_id,
            current_module_id=module_id,
            current_definition_id=definition_id,
            seed_signature=curr.seed_signature,
            direction=direction,
            call_chain=chain,
            hop_count=chain.hop_count,
            readiness_id=read_id,
            completeness=step_comp,
            intrinsic_uncertainty_reasons=curr.intrinsic_uncertainty_reasons,
            semantic_uncertainty_reasons=combined_reasons,
            source_provenance=curr.source_provenance,
            analysis_context_digest=self._policy_sha,
            policy_version="0.1.0",
            origin_module_id=curr.origin_module_id,
            origin_definition_id=curr.origin_definition_id,
            origin_source_span=curr.origin_source_span,
            origin_source_target_path=curr.origin_source_target_path,
            seed_definition_ids=seed_definition_ids,
            direct_taint_spans=direct_taint_spans,
        )

    def _record_recursion_or_cycle(
        self,
        curr: MultiHopState,
        target_module_id: str,
        target_def_id: str,
        direct_key: str,
        cycle_key_name: str,
        seen_cycles: set[tuple[str, str, str]],
        cycles: list[MultiHopCycleEvidence],
        intrinsic_reasons: set[MultiHopIntrinsicReason],
    ) -> bool:
        """Detect and record direct recursion or a chain cycle; return True if found."""

        if (
            curr.current_module_id == target_module_id
            and curr.current_definition_id == target_def_id
        ):
            intrinsic_reasons.add(MultiHopIntrinsicReason.RECURSION_DETECTED)
            cycle_key = (target_module_id, target_def_id, direct_key)
            if (
                cycle_key not in seen_cycles
                and len(cycles) < MAX_CYCLE_RECORDS_PER_PROJECT
            ):
                seen_cycles.add(cycle_key)
                c_id = multi_hop_cycle_evidence_id(
                    target_module_id, target_def_id, curr.call_chain, True
                )
                cycles.append(
                    MultiHopCycleEvidence(
                        cycle_id=c_id,
                        cycle_module_id=target_module_id,
                        cycle_definition_id=target_def_id,
                        call_chain=curr.call_chain,
                        is_direct_recursion=True,
                    )
                )
            return True

        visited_in_chain = {
            (h.from_module_id, h.from_definition_id) for h in curr.call_chain.hops
        }
        if (target_module_id, target_def_id) in visited_in_chain:
            intrinsic_reasons.add(
                MultiHopIntrinsicReason.INTERPROCEDURAL_CYCLE_DETECTED
            )
            cycle_key = (target_module_id, target_def_id, cycle_key_name)
            if (
                cycle_key not in seen_cycles
                and len(cycles) < MAX_CYCLE_RECORDS_PER_PROJECT
            ):
                seen_cycles.add(cycle_key)
                c_id = multi_hop_cycle_evidence_id(
                    target_module_id, target_def_id, curr.call_chain, False
                )
                cycles.append(
                    MultiHopCycleEvidence(
                        cycle_id=c_id,
                        cycle_module_id=target_module_id,
                        cycle_definition_id=target_def_id,
                        call_chain=curr.call_chain,
                        is_direct_recursion=False,
                    )
                )
            return True

        return False

    # -----------------------------------------------------------------
    # Lookup helpers
    # -----------------------------------------------------------------

    def _function_data_flow(
        self, module_id: str, definition_id: str
    ) -> FunctionDataFlow | None:
        inp = self._inputs_by_module.get(module_id)
        if inp is None:
            return None
        return next(
            (f for f in inp.data_flow.functions if f.definition_id == definition_id),
            None,
        )

    def _function_cfg(self, module_id: str, definition_id: str):
        inp = self._inputs_by_module.get(module_id)
        if inp is None:
            return None
        return next(
            (f for f in inp.cfg.functions if f.definition_id == definition_id), None
        )

    def _callee_parameter_definition_id(
        self,
        module_id: str,
        definition_id: str,
        parameter_name: str,
        parameter_span: SourceSpan,
    ) -> str | None:
        data_flow = self._function_data_flow(module_id, definition_id)
        if data_flow is None:
            return None
        for definition in data_flow.definitions:
            if (
                definition.kind is DefinitionKind.PARAMETER
                and definition.name == parameter_name
                and definition.span == parameter_span
            ):
                return definition.definition_id
        return None

    def _sink_calls(
        self, module_id: str, definition_id: str
    ) -> tuple[CallReference, ...]:
        inp = self._inputs_by_module.get(module_id)
        if inp is None:
            return ()
        sink_targets = frozenset(self._policy.sink_call_targets)
        return tuple(
            sorted(
                (
                    call
                    for call in inp.module_input.module.parsed_module.calls
                    if call.execution_kind is CallExecutionKind.RUNTIME
                    and call.scope.kind is ScopeOwnershipKind.DEFINITION
                    and call.scope.definition_id == definition_id
                    and call.target_path in sink_targets
                ),
                key=python_taint_call_order_key,
            )
        )

    def _source_calls(
        self, module_id: str, definition_id: str
    ) -> tuple[CallReference, ...]:
        inp = self._inputs_by_module.get(module_id)
        if inp is None:
            return ()
        source_targets = frozenset(self._policy.source_call_targets)
        return tuple(
            sorted(
                (
                    call
                    for call in inp.module_input.module.parsed_module.calls
                    if call.execution_kind is CallExecutionKind.RUNTIME
                    and call.scope.kind is ScopeOwnershipKind.DEFINITION
                    and call.scope.definition_id == definition_id
                    and call.target_path in source_targets
                ),
                key=python_taint_call_order_key,
            )
        )

    def _origin_source_call_for_return_seed(
        self,
        callee_module_id: str,
        callee_definition_id: str,
        returned_expression_span: SourceSpan,
    ) -> CallReference | None:
        inp = self._inputs_by_module.get(callee_module_id)
        if inp is None:
            return None
        source_targets = frozenset(self._policy.source_call_targets)
        candidates = [
            call
            for call in inp.module_input.module.parsed_module.calls
            if call.execution_kind is CallExecutionKind.RUNTIME
            and call.target_path in source_targets
            and call.scope.kind is ScopeOwnershipKind.DEFINITION
            and call.scope.definition_id == callee_definition_id
        ]
        if not candidates:
            return None
        for call in candidates:
            if source_span_is_within(
                call.span, returned_expression_span
            ) or source_span_is_within(returned_expression_span, call.span):
                return call
        return sorted(candidates, key=python_taint_call_order_key)[0]

    def _function_syntax(
        self,
        module_id: str,
        data_flow: FunctionDataFlow,
        cfg_function: FunctionCFG,
        relevant_call_spans: frozenset[SourceSpan],
    ) -> PythonTaintSyntaxFacts:
        snapshot = self._inputs_by_module[module_id].module_input.snapshot
        tree = parse_valid_python_tree(
            snapshot.content, snapshot.path, load_python_language()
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
                "Multi-hop seeded function has no matching Python syntax node.",
                f"Definition: {data_flow.definition_id}.",
            )
        return extract_python_taint_syntax_facts(
            function_node, cfg_function, relevant_call_spans
        )

    # -----------------------------------------------------------------
    # Seeded reach primitives
    # -----------------------------------------------------------------

    def _reaching_by_use(
        self, data_flow: FunctionDataFlow
    ) -> dict[str, frozenset[str]]:
        index: dict[str, set[str]] = {}
        for relation in data_flow.reaching_definitions:
            index.setdefault(relation.use_id, set()).add(relation.definition_id)
        return {use_id: frozenset(ids) for use_id, ids in index.items()}

    def _definition_reach(
        self,
        data_flow: FunctionDataFlow,
        syntax: PythonTaintSyntaxFacts,
        reaching_by_use: dict[str, frozenset[str]],
        seed_definition_ids: frozenset[str],
        direct_taint_spans: tuple[SourceSpan, ...],
    ) -> frozenset[str]:
        definitions = tuple(
            sorted(data_flow.definitions, key=variable_definition_order_key)
        )
        uses = tuple(sorted(data_flow.uses, key=variable_use_order_key))
        definition_starts = tuple(value.span.start_byte for value in definitions)
        use_starts = tuple(value.span.start_byte for value in uses)

        dependents: dict[str, set[str]] = {}
        directly_tainted: set[str] = set()
        for assignment in syntax.assignments:
            targets: list[VariableDefinition] = []
            index = bisect_left(definition_starts, assignment.target_span.start_byte)
            while (
                index < len(definitions)
                and definitions[index].span.start_byte
                <= assignment.target_span.end_byte
            ):
                definition = definitions[index]
                if source_span_is_within(definition.span, assignment.target_span):
                    targets.append(definition)
                index += 1

            containers = (
                (assignment.value_span, assignment.target_span)
                if assignment.reads_target
                else (assignment.value_span,)
            )
            upstream: set[str] = set()
            value_is_directly_tainted = any(
                source_span_is_within(direct_span, assignment.value_span)
                for direct_span in direct_taint_spans
            )
            for container in containers:
                idx = bisect_left(use_starts, container.start_byte)
                while (
                    idx < len(uses) and uses[idx].span.start_byte <= container.end_byte
                ):
                    use = uses[idx]
                    if source_span_is_within(use.span, container):
                        upstream.update(reaching_by_use.get(use.use_id, ()))
                    idx += 1
            for target in targets:
                for upstream_id in upstream:
                    dependents.setdefault(upstream_id, set()).add(target.definition_id)
                if value_is_directly_tainted:
                    directly_tainted.add(target.definition_id)

        tainted: set[str] = set(seed_definition_ids) | directly_tainted
        worklist = list(tainted)
        while worklist:
            current = worklist.pop()
            for dependent in dependents.get(current, ()):
                if dependent not in tainted:
                    tainted.add(dependent)
                    worklist.append(dependent)
        return frozenset(tainted)

    def _span_reach(
        self,
        data_flow: FunctionDataFlow,
        reaching_by_use: dict[str, frozenset[str]],
        tainted_definition_ids: frozenset[str],
        direct_taint_spans: tuple[SourceSpan, ...],
        target_span: SourceSpan,
    ) -> bool:
        for direct_span in direct_taint_spans:
            if source_span_is_within(direct_span, target_span):
                return True
        uses = tuple(sorted(data_flow.uses, key=variable_use_order_key))
        use_starts = tuple(value.span.start_byte for value in uses)
        index = bisect_left(use_starts, target_span.start_byte)
        while index < len(uses) and uses[index].span.start_byte <= target_span.end_byte:
            use = uses[index]
            if source_span_is_within(use.span, target_span) and (
                reaching_by_use.get(use.use_id, frozenset()) & tainted_definition_ids
            ):
                return True
            index += 1
        return False
