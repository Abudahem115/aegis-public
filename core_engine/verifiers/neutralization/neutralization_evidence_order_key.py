"""Explicit deterministic ordering for neutralization evidence."""

from .neutralization_evidence import NeutralizationEvidence


def neutralization_evidence_order_key(
    evidence: NeutralizationEvidence,
) -> tuple[int, int, str, tuple[str, ...]]:
    """Order evidence by source coordinates and stable identities."""

    return (
        evidence.span.start_byte,
        evidence.span.end_byte,
        evidence.mechanism.value,
        evidence.target_path,
    )
