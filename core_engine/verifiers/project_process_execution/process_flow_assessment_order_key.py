"""Canonical order for project process-flow assessments."""

from .process_flow_assessment import ProcessFlowAssessment


def process_flow_assessment_order_key(
    value: ProcessFlowAssessment,
) -> tuple[str, str, int, int, str, str, int, int, int, str, str]:
    """Follow the upstream flow order and break ties by assessment identity."""

    flow = value.flow
    return (
        flow.source_module_id,
        flow.source_definition_id,
        flow.source_span.start_byte,
        flow.source_span.end_byte,
        flow.sink_module_id,
        flow.sink_definition_id,
        flow.sink_span.start_byte,
        flow.sink_span.end_byte,
        flow.sink_argument_index,
        flow.call_chain.chain_id,
        value.assessment_id,
    )
