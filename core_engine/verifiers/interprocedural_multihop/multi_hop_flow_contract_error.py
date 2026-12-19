"""Contract error checker for MultiHopFlow."""

from ...parsers import SourceSpan
from .interprocedural_call_chain import InterproceduralCallChain
from .interprocedural_call_chain_contract_error import (
    interprocedural_call_chain_contract_error,
)
from .multi_hop_completeness import MultiHopCompleteness
from .multi_hop_flow import MultiHopFlow
from .multi_hop_flow_id import multi_hop_flow_id
from .multi_hop_flow_terminal_seed_span_order_key import (
    multi_hop_flow_terminal_seed_span_order_key,
)
from .multi_hop_intrinsic_reason import MultiHopIntrinsicReason


def multi_hop_flow_contract_error(
    flow: MultiHopFlow,
) -> str | None:
    """Validate MultiHopFlow invariants."""

    if not isinstance(flow.flow_id, str) or len(flow.flow_id) != 64:
        return "MultiHopFlow.flow_id must be a 64-character SHA-256 hex string."
    if not isinstance(flow.source_module_id, str) or not flow.source_module_id:
        return "MultiHopFlow.source_module_id must be a non-empty string."
    if not isinstance(flow.source_definition_id, str) or not flow.source_definition_id:
        return "MultiHopFlow.source_definition_id must be a non-empty string."
    if not isinstance(flow.source_span, SourceSpan):
        return "MultiHopFlow.source_span must be a SourceSpan."
    if not isinstance(flow.source_target_path, tuple):
        return "MultiHopFlow.source_target_path must be a tuple."

    if not isinstance(flow.sink_module_id, str) or not flow.sink_module_id:
        return "MultiHopFlow.sink_module_id must be a non-empty string."
    if not isinstance(flow.sink_definition_id, str) or not flow.sink_definition_id:
        return "MultiHopFlow.sink_definition_id must be a non-empty string."
    if not isinstance(flow.sink_span, SourceSpan):
        return "MultiHopFlow.sink_span must be a SourceSpan."
    if not isinstance(flow.sink_target_path, tuple):
        return "MultiHopFlow.sink_target_path must be a tuple."
    if not isinstance(flow.sink_argument_index, int) or flow.sink_argument_index < 0:
        return "MultiHopFlow.sink_argument_index must be a non-negative integer."

    if not isinstance(flow.terminal_seed_definition_ids, tuple) or any(
        not isinstance(value, str) or not value or "\x00" in value
        for value in flow.terminal_seed_definition_ids
    ):
        return "MultiHopFlow.terminal_seed_definition_ids must be non-empty strings."
    if flow.terminal_seed_definition_ids != tuple(
        sorted(set(flow.terminal_seed_definition_ids))
    ):
        return "MultiHopFlow.terminal_seed_definition_ids must be unique and ordered."
    if not isinstance(flow.terminal_seed_spans, tuple) or any(
        not isinstance(value, SourceSpan) for value in flow.terminal_seed_spans
    ):
        return "MultiHopFlow.terminal_seed_spans must be a tuple of SourceSpan."
    if flow.terminal_seed_spans != tuple(
        sorted(
            flow.terminal_seed_spans, key=multi_hop_flow_terminal_seed_span_order_key
        )
    ):
        return "MultiHopFlow.terminal_seed_spans must be explicitly ordered."
    if bool(flow.terminal_seed_definition_ids) == bool(flow.terminal_seed_spans):
        return (
            "MultiHopFlow must carry exactly one terminal-seed provenance kind: "
            "definition_ids XOR spans, never both or neither."
        )

    if not isinstance(flow.call_chain, InterproceduralCallChain):
        return "MultiHopFlow.call_chain must be an InterproceduralCallChain."
    chain_err = interprocedural_call_chain_contract_error(flow.call_chain)
    if chain_err is not None:
        return chain_err

    if not isinstance(flow.completeness, MultiHopCompleteness):
        return "MultiHopFlow.completeness must be a MultiHopCompleteness member."
    if not isinstance(flow.intrinsic_uncertainty_reasons, tuple):
        return "MultiHopFlow.intrinsic_uncertainty_reasons must be a tuple."
    for r in flow.intrinsic_uncertainty_reasons:
        if not isinstance(r, MultiHopIntrinsicReason):
            return f"MultiHopFlow contains invalid intrinsic uncertainty reason: {r!r}."
    if not isinstance(flow.semantic_uncertainty_reasons, tuple):
        return "MultiHopFlow.semantic_uncertainty_reasons must be a tuple."
    for s in flow.semantic_uncertainty_reasons:
        if not isinstance(s, str) or not s:
            return "MultiHopFlow.semantic_uncertainty_reasons must contain non-empty strings."

    has_reasons = bool(
        flow.intrinsic_uncertainty_reasons or flow.semantic_uncertainty_reasons
    )
    if has_reasons and flow.completeness is not MultiHopCompleteness.PARTIAL:
        return "MultiHopFlow must be PARTIAL when uncertainty reasons are present."
    if not has_reasons and flow.completeness is not MultiHopCompleteness.COMPLETE:
        return "MultiHopFlow must be COMPLETE when no uncertainty reasons are present."

    if not isinstance(flow.evidence_chain, tuple):
        return "MultiHopFlow.evidence_chain must be a tuple."

    expected_id = multi_hop_flow_id(
        flow.source_module_id,
        flow.source_definition_id,
        flow.source_span,
        flow.source_target_path,
        flow.sink_module_id,
        flow.sink_definition_id,
        flow.sink_span,
        flow.sink_target_path,
        flow.sink_argument_index,
        flow.terminal_seed_definition_ids,
        flow.terminal_seed_spans,
        flow.call_chain,
        flow.completeness,
        flow.intrinsic_uncertainty_reasons,
        flow.semantic_uncertainty_reasons,
        flow.evidence_chain,
    )
    if flow.flow_id != expected_id:
        return (
            f"MultiHopFlow.flow_id digest mismatch: "
            f"expected '{expected_id}', got '{flow.flow_id}'."
        )

    return None
