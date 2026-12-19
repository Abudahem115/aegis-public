"""Deterministic sort key for MultiHopProcessEvidence."""

from .multi_hop_process_evidence import MultiHopProcessEvidence


def multi_hop_process_evidence_order_key(
    evidence: MultiHopProcessEvidence,
) -> tuple[str, str, str]:
    """Sort key for MultiHopProcessEvidence."""

    return (
        evidence.multi_hop_flow.flow_id,
        evidence.process_invocation.evaluation_id,
        evidence.evidence_id,
    )
