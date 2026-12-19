"""Bounded Python implementation of interprocedural return taint bridge."""

from bisect import bisect_left
from collections import deque

from ....exceptions import (
    TaintAnalysisError,
    VerifierContractError,
    VerifierResourceLimitError,
)
from ....parsers import CallExecutionKind, CallGraph, LanguageId, ScopeOwnershipKind
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import (
    parse_valid_python_tree,
)
from ....parsers.source_span_is_within import source_span_is_within
from ...data_flow import VariableDefinition, VariableUse
from ...data_flow.variable_definition_order_key import (
    variable_definition_order_key,
)
from ...data_flow.variable_use_order_key import variable_use_order_key
from ...interprocedural import call_graph_sha256
from ...interprocedural_return import ProjectReturnBindings, ReturnBinding
from ...interprocedural_return_taint import (
    INTERPROCEDURAL_RETURN_TAINT_SCHEMA_VERSION,
    MAX_RETURN_TAINT_FLOWS,
    MAX_RETURN_TAINT_SEEDS,
    MAX_RETURN_TAINT_UNCERTAINTIES,
    InterproceduralReturnTaintCompleteness,
    InterproceduralReturnTaintFlow,
    InterproceduralReturnTaintSeed,
    InterproceduralReturnTaintUncertainty,
    ProjectInterproceduralReturnTaint,
    interprocedural_return_taint_flow_id,
    interprocedural_return_taint_flow_order_key,
    interprocedural_return_taint_seed_id,
    interprocedural_return_taint_seed_order_key,
    interprocedural_return_taint_uncertainty_order_key,
    project_interprocedural_return_taint_id,
    validate_project_interprocedural_return_taint,
)
from ...interprocedural_taint import InterproceduralTaintModuleInput
from ...taint import TaintCompleteness, TaintPolicy, taint_policy_sha256
from .extract_python_taint_syntax_facts import (
    extract_python_taint_syntax_facts,
)
from .python_function_nodes import python_function_nodes
from .python_taint_call_order_key import python_taint_call_order_key
from .solve_python_taint_definition_paths import (
    solve_python_taint_definition_paths,
)


class PythonReturnTaintBridge:
    """Propagate return value taint from callee return expressions to caller sinks."""

    def __init__(
        self,
        inputs: tuple[InterproceduralTaintModuleInput, ...],
        graph: CallGraph,
        return_bindings: ProjectReturnBindings,
        selected_binding_ids: tuple[str, ...],
        policy: TaintPolicy,
    ) -> None:
        self._inputs = inputs
        self._graph = graph
        self._return_bindings = return_bindings
        self._selected_binding_ids = selected_binding_ids
        self._policy = policy
        self._input_by_module_id = {
            val.module_input.module.module_id: val for val in inputs
        }

    def build(self) -> ProjectInterproceduralReturnTaint:
        """Seed tainted return expressions and solve forward propagation in caller."""

        if self._graph.language_id is not LanguageId.PYTHON:
            raise VerifierContractError(
                "Python return taint bridge received non-Python call graph."
            )

        neutral_inputs = tuple(val.module_input for val in self._inputs)
        cg_digest = call_graph_sha256(self._graph, neutral_inputs)
        pol_digest = taint_policy_sha256(self._policy)

        binding_by_id = {b.binding_id: b for b in self._return_bindings.bindings}
        selected_bindings: list[ReturnBinding] = []
        for b_id in self._selected_binding_ids:
            binding = binding_by_id.get(b_id)
            if binding is not None:
                selected_bindings.append(binding)

        seeds: list[InterproceduralReturnTaintSeed] = []
        flows: list[InterproceduralReturnTaintFlow] = []
        uncertainties: list[InterproceduralReturnTaintUncertainty] = []
        is_partial = False

        seeds_by_caller: dict[
            tuple[str, str],
            list[tuple[InterproceduralReturnTaintSeed, ReturnBinding]],
        ] = {}

        for binding in selected_bindings:
            if binding.returned_expression_span is None:
                continue

            callee_mod_input = self._input_by_module_id.get(binding.callee_module_id)
            if callee_mod_input is None:
                continue

            # Check callee taint completeness
            callee_fn_taint = next(
                (
                    f
                    for f in callee_mod_input.taint.functions
                    if f.definition_id == binding.callee_definition_id
                ),
                None,
            )
            if (
                callee_fn_taint is not None
                and callee_fn_taint.completeness is not TaintCompleteness.COMPLETE
            ):
                is_partial = True
                uncertainties.append(
                    InterproceduralReturnTaintUncertainty(
                        seed_id=None,
                        caller_module_id=binding.caller_module_id,
                        reason="python.callee_function_taint_partial",
                    )
                )

            # Find matching taint source in callee reaching return expression
            callee_taint_flow_id = self._find_callee_taint_source_id(
                callee_mod_input,
                binding,
            )

            if callee_taint_flow_id is None:
                continue

            seed_id = interprocedural_return_taint_seed_id(
                binding.binding_id,
                callee_taint_flow_id,
                binding.return_site_id,
                binding.call_edge_id,
                binding.call_site_id,
                binding.caller_call_value_id,
                binding.caller_module_id,
                binding.caller_source_sha256,
                binding.callee_module_id,
                binding.callee_source_sha256,
            )
            seed = InterproceduralReturnTaintSeed(
                seed_id=seed_id,
                return_binding_id=binding.binding_id,
                callee_taint_flow_id=callee_taint_flow_id,
                return_site_id=binding.return_site_id,
                call_edge_id=binding.call_edge_id,
                call_site_id=binding.call_site_id,
                caller_call_value_id=binding.caller_call_value_id,
                caller_module_id=binding.caller_module_id,
                caller_source_sha256=binding.caller_source_sha256,
                callee_module_id=binding.callee_module_id,
                callee_source_sha256=binding.callee_source_sha256,
                completeness=InterproceduralReturnTaintCompleteness(
                    binding.completeness.value
                ),
            )
            seeds.append(seed)
            seeds_by_caller.setdefault(
                (binding.caller_module_id, binding.caller_definition_id), []
            ).append((seed, binding))

        # Forward propagate seeds grouped by caller function
        for (
            caller_mod_id,
            caller_def_id,
        ), caller_seed_pairs in seeds_by_caller.items():
            caller_mod_input = self._input_by_module_id.get(caller_mod_id)
            if caller_mod_input is None:
                continue

            caller_flows = self._propagate_for_caller_function(
                caller_mod_input,
                caller_def_id,
                caller_seed_pairs,
            )
            flows.extend(caller_flows)

        # Propagate uncertainties from return bindings
        for u in self._return_bindings.uncertainties:
            is_partial = True
            uncertainties.append(
                InterproceduralReturnTaintUncertainty(
                    seed_id=None,
                    caller_module_id=u.callee_module_id,
                    reason=u.reason,
                )
            )

        if len(seeds) > MAX_RETURN_TAINT_SEEDS:
            raise VerifierResourceLimitError(
                "Return taint seeds exceeded project budget.",
                f"Count: {len(seeds)}, limit: {MAX_RETURN_TAINT_SEEDS}.",
            )
        if len(flows) > MAX_RETURN_TAINT_FLOWS:
            raise VerifierResourceLimitError(
                "Return taint flows exceeded project budget.",
                f"Count: {len(flows)}, limit: {MAX_RETURN_TAINT_FLOWS}.",
            )
        if len(uncertainties) > MAX_RETURN_TAINT_UNCERTAINTIES:
            raise VerifierResourceLimitError(
                "Return taint uncertainties exceeded project budget.",
                f"Count: {len(uncertainties)}, limit: {MAX_RETURN_TAINT_UNCERTAINTIES}.",
            )

        ordered_seeds = tuple(
            sorted(seeds, key=interprocedural_return_taint_seed_order_key)
        )
        ordered_flows = tuple(
            sorted(flows, key=interprocedural_return_taint_flow_order_key)
        )
        ordered_uncertainties = tuple(
            sorted(
                uncertainties,
                key=interprocedural_return_taint_uncertainty_order_key,
            )
        )
        completeness = (
            InterproceduralReturnTaintCompleteness.PARTIAL
            if is_partial
            or any(
                s.completeness is InterproceduralReturnTaintCompleteness.PARTIAL
                for s in ordered_seeds
            )
            else InterproceduralReturnTaintCompleteness.COMPLETE
        )

        result_id = project_interprocedural_return_taint_id(
            INTERPROCEDURAL_RETURN_TAINT_SCHEMA_VERSION,
            cg_digest,
            pol_digest,
            ordered_seeds,
            ordered_flows,
            ordered_uncertainties,
            completeness,
        )

        result = ProjectInterproceduralReturnTaint(
            schema_version=INTERPROCEDURAL_RETURN_TAINT_SCHEMA_VERSION,
            result_id=result_id,
            call_graph_digest=cg_digest,
            policy_digest=pol_digest,
            seeds=ordered_seeds,
            flows=ordered_flows,
            uncertainties=ordered_uncertainties,
            completeness=completeness,
        )

        validate_project_interprocedural_return_taint(
            result,
            neutral_inputs,
            self._graph,
            self._policy,
        )
        return result

    def _find_callee_taint_source_id(
        self,
        callee_mod_input: InterproceduralTaintModuleInput,
        binding: ReturnBinding,
    ) -> str | None:
        """Find if callee return expression is reached by any policy source."""

        if binding.returned_expression_span is None:
            return None

        source_targets = frozenset(self._policy.source_call_targets)
        callee_sources = tuple(
            c
            for c in callee_mod_input.module_input.module.parsed_module.calls
            if c.target_path in source_targets
            and c.scope.definition_id == binding.callee_definition_id
        )
        if not callee_sources:
            return None

        # Check 1: Direct source return, e.g. return input()
        for src in callee_sources:
            if source_span_is_within(
                src.span,
                binding.returned_expression_span,
            ) or source_span_is_within(
                binding.returned_expression_span,
                src.span,
            ):
                return (
                    f"source-call:{callee_mod_input.module_input.module.module_id}:"
                    f"{binding.callee_definition_id}:{src.span.start_byte}:{src.span.end_byte}"
                )

        # Check 2: Variable assigned from source, e.g. x = input(); return x
        callee_func_df = next(
            (
                f
                for f in callee_mod_input.data_flow.functions
                if f.definition_id == binding.callee_definition_id
            ),
            None,
        )
        callee_func_cfg = next(
            (
                f
                for f in callee_mod_input.cfg.functions
                if f.definition_id == binding.callee_definition_id
            ),
            None,
        )
        if callee_func_df is None or callee_func_cfg is None:
            return None

        snapshot = callee_mod_input.module_input.snapshot
        tree = parse_valid_python_tree(
            snapshot.content,
            snapshot.path,
            load_python_language(),
        )
        func_nodes = {
            (node.start_byte, node.end_byte): node
            for node in python_function_nodes(tree.root_node)
        }
        func_node = func_nodes.get(
            (callee_func_df.span.start_byte, callee_func_df.span.end_byte)
        )
        if func_node is None:
            return None

        syntax = extract_python_taint_syntax_facts(
            func_node,
            callee_func_cfg,
            frozenset(c.span for c in callee_sources),
        )
        def_paths = solve_python_taint_definition_paths(
            callee_func_df,
            syntax,
            callee_sources,
        )
        tainted_defs = {p.definition_id for p in def_paths}

        reaching_by_use: dict[str, set[str]] = {}
        for relation in callee_func_df.reaching_definitions:
            reaching_by_use.setdefault(relation.use_id, set()).add(
                relation.definition_id
            )

        for use in callee_func_df.uses:
            if source_span_is_within(use.span, binding.returned_expression_span):
                reaching = reaching_by_use.get(use.use_id, set())
                if reaching & tainted_defs:
                    matching = next(p for p in def_paths if p.definition_id in reaching)
                    return (
                        f"source-path:{callee_mod_input.module_input.module.module_id}:"
                        f"{binding.callee_definition_id}:{matching.source_span.start_byte}:"
                        f"{matching.source_span.end_byte}"
                    )

        return None

    def _propagate_for_caller_function(
        self,
        caller_mod_input: InterproceduralTaintModuleInput,
        caller_def_id: str,
        seed_pairs: list[tuple[InterproceduralReturnTaintSeed, ReturnBinding]],
    ) -> list[InterproceduralReturnTaintFlow]:
        """Solve forward reaching taint from returned seeds inside one caller function."""

        flows: list[InterproceduralReturnTaintFlow] = []
        func_df = next(
            (
                f
                for f in caller_mod_input.data_flow.functions
                if f.definition_id == caller_def_id
            ),
            None,
        )
        func_cfg = next(
            (
                f
                for f in caller_mod_input.cfg.functions
                if f.definition_id == caller_def_id
            ),
            None,
        )
        if func_df is None or func_cfg is None:
            return flows

        snapshot = caller_mod_input.module_input.snapshot
        tree = parse_valid_python_tree(
            snapshot.content,
            snapshot.path,
            load_python_language(),
        )
        func_nodes = {
            (node.start_byte, node.end_byte): node
            for node in python_function_nodes(tree.root_node)
        }
        func_node = func_nodes.get((func_df.span.start_byte, func_df.span.end_byte))
        if func_node is None:
            raise TaintAnalysisError(
                "Caller function has no matching AST node.",
                f"Definition: {caller_def_id}.",
            )

        sink_targets = frozenset(self._policy.sink_call_targets)
        sink_calls = tuple(
            sorted(
                (
                    call
                    for call in caller_mod_input.module_input.module.parsed_module.calls
                    if call.execution_kind is CallExecutionKind.RUNTIME
                    and call.scope.kind is ScopeOwnershipKind.DEFINITION
                    and call.scope.definition_id == caller_def_id
                    and call.target_path in sink_targets
                ),
                key=python_taint_call_order_key,
            )
        )
        relevant_spans = frozenset(call.span for call in sink_calls)
        syntax = extract_python_taint_syntax_facts(
            func_node,
            func_cfg,
            relevant_spans,
        )

        reaching_by_use: dict[str, set[str]] = {}
        for relation in func_df.reaching_definitions:
            reaching_by_use.setdefault(relation.use_id, set()).add(
                relation.definition_id
            )

        definitions = tuple(
            sorted(func_df.definitions, key=variable_definition_order_key)
        )
        uses = tuple(sorted(func_df.uses, key=variable_use_order_key))
        definition_starts = tuple(value.span.start_byte for value in definitions)
        use_starts = tuple(value.span.start_byte for value in uses)

        # Build assignment dependencies
        dependencies: dict[str, set[str]] = {}
        for assignment in syntax.assignments:
            targets: list[VariableDefinition] = []
            idx = bisect_left(definition_starts, assignment.target_span.start_byte)
            while (
                idx < len(definitions)
                and definitions[idx].span.start_byte <= assignment.target_span.end_byte
            ):
                d = definitions[idx]
                if source_span_is_within(d.span, assignment.target_span):
                    targets.append(d)
                idx += 1

            val_uses: list[VariableUse] = []
            idx = bisect_left(use_starts, assignment.value_span.start_byte)
            while (
                idx < len(uses)
                and uses[idx].span.start_byte <= assignment.value_span.end_byte
            ):
                u = uses[idx]
                if source_span_is_within(u.span, assignment.value_span):
                    val_uses.append(u)
                idx += 1

            upstream = {
                def_id for u in val_uses for def_id in reaching_by_use.get(u.use_id, ())
            }
            for t in targets:
                dependencies.setdefault(t.definition_id, set()).update(upstream)

        dependents: dict[str, set[str]] = {}
        for target_id, upstream_ids in dependencies.items():
            for upstream_id in upstream_ids:
                dependents.setdefault(upstream_id, set()).add(target_id)

        for seed, binding in seed_pairs:
            # Case 1: Direct nested argument inside a sink call
            for sink in sink_calls:
                if binding.call_span != sink.span and source_span_is_within(
                    binding.call_span, sink.span
                ):
                    flow_id = interprocedural_return_taint_flow_id(
                        seed.seed_id,
                        binding.caller_module_id,
                        binding.caller_definition_id,
                        binding.caller_source_sha256,
                        binding.caller_call_value_id,
                        None,
                        sink.span,
                        "SINK",
                    )
                    flow = InterproceduralReturnTaintFlow(
                        flow_id=flow_id,
                        seed_id=seed.seed_id,
                        caller_module_id=binding.caller_module_id,
                        caller_definition_id=binding.caller_definition_id,
                        caller_source_sha256=binding.caller_source_sha256,
                        caller_call_value_id=binding.caller_call_value_id,
                        target_variable_name=None,
                        target_span=sink.span,
                        sink_kind="SINK",
                        completeness=seed.completeness,
                    )
                    flows.append(flow)

            # Case 2: Assignment to variable x = call()
            seeded_definitions: set[str] = set()
            for assignment in syntax.assignments:
                if source_span_is_within(binding.call_span, assignment.value_span):
                    idx = bisect_left(
                        definition_starts, assignment.target_span.start_byte
                    )
                    while (
                        idx < len(definitions)
                        and definitions[idx].span.start_byte
                        <= assignment.target_span.end_byte
                    ):
                        d = definitions[idx]
                        if source_span_is_within(d.span, assignment.target_span):
                            seeded_definitions.add(d.definition_id)
                        idx += 1

            if not seeded_definitions:
                continue

            tainted_defs = set(seeded_definitions)
            worklist = deque(seeded_definitions)
            while worklist:
                curr = worklist.popleft()
                for dep in dependents.get(curr, ()):
                    if dep not in tainted_defs:
                        tainted_defs.add(dep)
                        worklist.append(dep)

            # Check if tainted definitions reach any sink argument
            call_facts_by_span = {c.call_span: c for c in syntax.calls}
            for sink in sink_calls:
                call_fact = call_facts_by_span.get(sink.span)
                if call_fact is None:
                    continue
                for arg_span in call_fact.argument_spans:
                    idx = bisect_left(use_starts, arg_span.start_byte)
                    while (
                        idx < len(uses)
                        and uses[idx].span.start_byte <= arg_span.end_byte
                    ):
                        u = uses[idx]
                        idx += 1
                        if not source_span_is_within(u.span, arg_span):
                            continue
                        reaching = reaching_by_use.get(u.use_id, set())
                        if reaching & tainted_defs:
                            flow_id = interprocedural_return_taint_flow_id(
                                seed.seed_id,
                                binding.caller_module_id,
                                binding.caller_definition_id,
                                binding.caller_source_sha256,
                                binding.caller_call_value_id,
                                u.name,
                                sink.span,
                                "SINK",
                            )
                            flow = InterproceduralReturnTaintFlow(
                                flow_id=flow_id,
                                seed_id=seed.seed_id,
                                caller_module_id=binding.caller_module_id,
                                caller_definition_id=binding.caller_definition_id,
                                caller_source_sha256=binding.caller_source_sha256,
                                caller_call_value_id=binding.caller_call_value_id,
                                target_variable_name=u.name,
                                target_span=sink.span,
                                sink_kind="SINK",
                                completeness=seed.completeness,
                            )
                            flows.append(flow)

        return flows
