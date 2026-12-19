"""Deterministic SHA-256 ID generator for MultiHopFlow."""

import json
from hashlib import sha256

from ...parsers import SourceSpan
from .interprocedural_call_chain import InterproceduralCallChain
from .multi_hop_completeness import MultiHopCompleteness
from .multi_hop_intrinsic_reason import MultiHopIntrinsicReason


def multi_hop_flow_id(
    source_module_id: str,
    source_definition_id: str,
    source_span: SourceSpan,
    source_target_path: tuple[str, ...],
    sink_module_id: str,
    sink_definition_id: str,
    sink_span: SourceSpan,
    sink_target_path: tuple[str, ...],
    sink_argument_index: int,
    terminal_seed_definition_ids: tuple[str, ...],
    terminal_seed_spans: tuple[SourceSpan, ...],
    call_chain: InterproceduralCallChain,
    completeness: MultiHopCompleteness,
    intrinsic_uncertainty_reasons: tuple[MultiHopIntrinsicReason, ...],
    semantic_uncertainty_reasons: tuple[str, ...],
    evidence_chain: tuple[str, ...],
) -> str:
    """Generate canonical SHA-256 identifier for a MultiHopFlow."""

    payload = {
        "source_module_id": source_module_id,
        "source_definition_id": source_definition_id,
        "source_span": {
            "start_byte": source_span.start_byte,
            "end_byte": source_span.end_byte,
            "start_line": source_span.start_line,
            "start_column": source_span.start_column,
            "end_line": source_span.end_line,
            "end_column": source_span.end_column,
        },
        "source_target_path": list(source_target_path),
        "sink_module_id": sink_module_id,
        "sink_definition_id": sink_definition_id,
        "sink_span": {
            "start_byte": sink_span.start_byte,
            "end_byte": sink_span.end_byte,
            "start_line": sink_span.start_line,
            "start_column": sink_span.start_column,
            "end_line": sink_span.end_line,
            "end_column": sink_span.end_column,
        },
        "sink_target_path": list(sink_target_path),
        "sink_argument_index": sink_argument_index,
        "terminal_seed_definition_ids": list(terminal_seed_definition_ids),
        "terminal_seed_spans": [
            {
                "start_byte": s.start_byte,
                "end_byte": s.end_byte,
                "start_line": s.start_line,
                "start_column": s.start_column,
                "end_line": s.end_line,
                "end_column": s.end_column,
            }
            for s in terminal_seed_spans
        ],
        "call_chain_id": call_chain.chain_id,
        "completeness": completeness.value,
        "intrinsic_uncertainty_reasons": [
            r.value for r in intrinsic_uncertainty_reasons
        ],
        "semantic_uncertainty_reasons": list(semantic_uncertainty_reasons),
        "evidence_chain": list(evidence_chain),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
