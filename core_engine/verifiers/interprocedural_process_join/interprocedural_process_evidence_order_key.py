"""Deterministic sort key for InterproceduralProcessEvidence."""

from .interprocedural_process_evidence import InterproceduralProcessEvidence


def interprocedural_process_evidence_order_key(
    evidence: InterproceduralProcessEvidence,
) -> tuple[str, int, int, str, str, int, int, int, str]:
    """Sort by caller module, source span, edge, callee module, sink span, arg index, ID."""

    return (
        evidence.caller_module_id,
        evidence.source_span.start_byte,
        evidence.source_span.end_byte,
        evidence.call_edge_id,
        evidence.callee_module_id,
        evidence.sink_span.start_byte,
        evidence.sink_span.end_byte,
        evidence.sink_argument_index,
        evidence.evidence_id,
    )
