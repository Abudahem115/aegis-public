"""Join seeded callee paths to copied Python sink arguments."""

from bisect import bisect_left
from dataclasses import replace

from ....exceptions import TaintAnalysisError, VerifierResourceLimitError
from ....parsers import CallReference
from ....parsers.source_span_is_within import source_span_is_within
from ...data_flow import FunctionDataFlow
from ...interprocedural_taint import (
    InterproceduralTaintFlow,
    InterproceduralTaintSeed,
    interprocedural_taint_flow_id,
)
from ...interprocedural_taint.interprocedural_taint_flow_order_key import (
    interprocedural_taint_flow_order_key,
)
from ...interprocedural_taint.limits import (
    MAX_INTERPROCEDURAL_TAINT_FACT_INSPECTIONS_PER_FUNCTION,
    MAX_INTERPROCEDURAL_TAINT_FLOWS,
)
from .python_seeded_taint_definition_path import PythonSeededTaintDefinitionPath
from .python_taint_syntax_facts import PythonTaintSyntaxFacts


def build_python_seeded_taint_flows(
    data_flow: FunctionDataFlow,
    syntax: PythonTaintSyntaxFacts,
    sink_calls: tuple[CallReference, ...],
    definition_paths: tuple[PythonSeededTaintDefinitionPath, ...],
    seeds: tuple[InterproceduralTaintSeed, ...],
    reachable_cfg_node_ids: frozenset[str],
) -> tuple[InterproceduralTaintFlow, ...]:
    """Join each seed to every reachable sink argument it may reach."""

    call_facts_by_span = {value.call_span: value for value in syntax.calls}
    reaching_by_use: dict[str, set[str]] = {}
    for relation in data_flow.reaching_definitions:
        reaching_by_use.setdefault(relation.use_id, set()).add(relation.definition_id)
    paths_by_definition: dict[str, list[PythonSeededTaintDefinitionPath]] = {}
    for path in definition_paths:
        paths_by_definition.setdefault(path.definition_id, []).append(path)
    seed_by_id = {value.seed_id: value for value in seeds}
    ordered_uses = data_flow.uses
    use_starts = tuple(value.span.start_byte for value in ordered_uses)
    flows: list[InterproceduralTaintFlow] = []
    inspections = 0
    for sink in sink_calls:
        call_fact = call_facts_by_span.get(sink.span)
        if call_fact is None:
            raise TaintAnalysisError(
                "Runtime sink call has no copied Python bridge arguments.",
                f"Call starts at byte {sink.span.start_byte}.",
            )
        if call_fact.cfg_node_id not in reachable_cfg_node_ids:
            continue
        for argument_index, argument_span in enumerate(call_fact.argument_spans):
            candidates: dict[str, tuple[str, ...]] = {}
            use_index = bisect_left(use_starts, argument_span.start_byte)
            while (
                use_index < len(ordered_uses)
                and ordered_uses[use_index].span.start_byte <= argument_span.end_byte
            ):
                inspections += 1
                if (
                    inspections
                    > MAX_INTERPROCEDURAL_TAINT_FACT_INSPECTIONS_PER_FUNCTION
                ):
                    raise VerifierResourceLimitError(
                        "Python interprocedural sink-join budget exceeded.",
                        f"Definition: {data_flow.definition_id}.",
                    )
                use = ordered_uses[use_index]
                use_index += 1
                if not source_span_is_within(use.span, argument_span):
                    continue
                for definition_id in sorted(reaching_by_use.get(use.use_id, ())):
                    for path in paths_by_definition.get(definition_id, ()):
                        inspections += 1
                        if (
                            inspections
                            > MAX_INTERPROCEDURAL_TAINT_FACT_INSPECTIONS_PER_FUNCTION
                        ):
                            raise VerifierResourceLimitError(
                                "Python interprocedural sink-join budget exceeded.",
                                f"Definition: {data_flow.definition_id}.",
                            )
                        current = candidates.get(path.seed_id)
                        if current is None or (
                            len(path.definition_chain),
                            path.definition_chain,
                        ) < (len(current), current):
                            candidates[path.seed_id] = path.definition_chain
            for seed_id in sorted(candidates):
                seed = seed_by_id[seed_id]
                flow = InterproceduralTaintFlow(
                    flow_id="",
                    seed_id=seed.seed_id,
                    binding_id=seed.binding_id,
                    call_edge_id=seed.call_edge_id,
                    callee_module_id=seed.callee_module_id,
                    callee_definition_id=seed.callee_definition_id,
                    callee_source_sha256=seed.callee_source_sha256,
                    sink_target_path=sink.target_path or (),
                    sink_span=sink.span,
                    sink_argument_index=argument_index,
                    callee_definition_chain=candidates[seed_id],
                )
                flows.append(replace(flow, flow_id=interprocedural_taint_flow_id(flow)))
                if len(flows) > MAX_INTERPROCEDURAL_TAINT_FLOWS:
                    raise VerifierResourceLimitError(
                        "Python interprocedural taint flow budget exceeded.",
                        f"Limit: {MAX_INTERPROCEDURAL_TAINT_FLOWS}.",
                    )
    return tuple(sorted(set(flows), key=interprocedural_taint_flow_order_key))
