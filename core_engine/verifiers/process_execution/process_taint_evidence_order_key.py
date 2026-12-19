"""Deterministic ordering for process taint evidence."""

from .process_taint_evidence import ProcessTaintEvidence


def process_taint_evidence_order_key(
    evidence: ProcessTaintEvidence,
) -> tuple[int, int, int, int, str, str]:
    """Order copied evidence without relying on insertion order."""

    return (
        evidence.source_span.start_byte,
        evidence.source_span.end_byte,
        evidence.sink_argument_index,
        -1 if evidence.argv_index is None else evidence.argv_index,
        evidence.control_kind.value,
        evidence.taint_flow_id,
    )
