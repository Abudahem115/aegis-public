"""Build bounded source-to-sink flow evidence for one Python function."""

from bisect import bisect_left

from ....exceptions import TaintAnalysisError, VerifierResourceLimitError
from ....parsers import CallReference
from ....parsers.source_span_is_within import source_span_is_within
from ...data_flow import FunctionDataFlow
from ...taint import TaintFlow
from ...taint.limits import (
    MAX_TAINT_FACT_INSPECTIONS_PER_FUNCTION,
    MAX_TAINT_FLOWS_PER_FUNCTION,
)
from ...taint.taint_flow_order_key import taint_flow_order_key
from .python_taint_call_order_key import python_taint_call_order_key
from .python_taint_definition_path import PythonTaintDefinitionPath
from .python_taint_syntax_facts import PythonTaintSyntaxFacts


def build_python_taint_flows(
    data_flow: FunctionDataFlow,
    syntax: PythonTaintSyntaxFacts,
    source_calls: tuple[CallReference, ...],
    sink_calls: tuple[CallReference, ...],
    definition_paths: tuple[PythonTaintDefinitionPath, ...],
    reachable_cfg_node_ids: frozenset[str],
) -> tuple[TaintFlow, ...]:
    """Join copied sink arguments to direct and reaching source paths."""

    call_facts_by_span = {value.call_span: value for value in syntax.calls}
    reaching_by_use: dict[str, set[str]] = {}
    for relation in data_flow.reaching_definitions:
        reaching_by_use.setdefault(relation.use_id, set()).add(relation.definition_id)
    paths_by_definition: dict[str, list[PythonTaintDefinitionPath]] = {}
    for path in definition_paths:
        paths_by_definition.setdefault(path.definition_id, []).append(path)
    ordered_sources = tuple(sorted(source_calls, key=python_taint_call_order_key))
    source_starts = tuple(value.span.start_byte for value in ordered_sources)
    sources_by_key = {
        (
            value.span.start_byte,
            value.span.end_byte,
            value.target_path or (),
        ): value
        for value in ordered_sources
    }
    ordered_uses = data_flow.uses
    use_starts = tuple(value.span.start_byte for value in ordered_uses)
    flows: list[TaintFlow] = []
    inspections = 0
    for sink in sink_calls:
        call_fact = call_facts_by_span.get(sink.span)
        if call_fact is None:
            raise TaintAnalysisError(
                "Runtime sink call has no copied Python argument facts.",
                f"Call starts at byte {sink.span.start_byte}.",
            )
        if call_fact.cfg_node_id not in reachable_cfg_node_ids:
            continue
        argument_spans = call_fact.argument_spans
        for argument_index, argument_span in enumerate(argument_spans):
            candidates: dict[
                tuple[int, int, tuple[str, ...]],
                tuple[str, ...],
            ] = {}
            source_index = bisect_left(source_starts, argument_span.start_byte)
            while (
                source_index < len(ordered_sources)
                and ordered_sources[source_index].span.start_byte
                <= argument_span.end_byte
            ):
                inspections += 1
                if inspections > MAX_TAINT_FACT_INSPECTIONS_PER_FUNCTION:
                    raise VerifierResourceLimitError(
                        "Python taint fact-inspection budget exceeded.",
                        f"Definition: {data_flow.definition_id}.",
                    )
                source = ordered_sources[source_index]
                if source_span_is_within(source.span, argument_span):
                    source_key = (
                        source.span.start_byte,
                        source.span.end_byte,
                        source.target_path or (),
                    )
                    candidates[source_key] = ()
                source_index += 1
            use_index = bisect_left(use_starts, argument_span.start_byte)
            while (
                use_index < len(ordered_uses)
                and ordered_uses[use_index].span.start_byte <= argument_span.end_byte
            ):
                inspections += 1
                if inspections > MAX_TAINT_FACT_INSPECTIONS_PER_FUNCTION:
                    raise VerifierResourceLimitError(
                        "Python taint fact-inspection budget exceeded.",
                        f"Definition: {data_flow.definition_id}.",
                    )
                use = ordered_uses[use_index]
                use_index += 1
                if not source_span_is_within(use.span, argument_span):
                    continue
                for definition_id in sorted(reaching_by_use.get(use.use_id, ())):
                    for path in paths_by_definition.get(definition_id, ()):
                        inspections += 1
                        if inspections > MAX_TAINT_FACT_INSPECTIONS_PER_FUNCTION:
                            raise VerifierResourceLimitError(
                                "Python taint fact-inspection budget exceeded.",
                                f"Definition: {data_flow.definition_id}.",
                            )
                        source_key = (
                            path.source_span.start_byte,
                            path.source_span.end_byte,
                            path.source_target_path,
                        )
                        current = candidates.get(source_key)
                        if current is None or (
                            len(path.definition_chain),
                            path.definition_chain,
                        ) < (len(current), current):
                            candidates[source_key] = path.definition_chain
            for source_key in sorted(candidates):
                source_start, source_end, source_target = source_key
                source = sources_by_key[source_key]
                flows.append(
                    TaintFlow(
                        flow_id=(
                            f"{data_flow.definition_id}:taint:"
                            f"{source_start}:{source_end}:"
                            f"{sink.span.start_byte}:{sink.span.end_byte}:"
                            f"{argument_index}"
                        ),
                        source_target_path=source_target,
                        source_span=source.span,
                        sink_target_path=sink.target_path or (),
                        sink_span=sink.span,
                        sink_argument_index=argument_index,
                        definition_chain=candidates[source_key],
                    )
                )
                if len(flows) > MAX_TAINT_FLOWS_PER_FUNCTION:
                    raise VerifierResourceLimitError(
                        "Python taint flow budget exceeded.",
                        f"Definition: {data_flow.definition_id}.",
                    )
    result = tuple(sorted(set(flows), key=taint_flow_order_key))
    if len(result) > MAX_TAINT_FLOWS_PER_FUNCTION:
        raise VerifierResourceLimitError(
            "Python taint flow budget exceeded.",
            f"Definition: {data_flow.definition_id}.",
        )
    return result
