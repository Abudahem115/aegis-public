"""Explicit ordering for copied finding neutralization evidence."""

from .finding_neutralization_evidence import FindingNeutralizationEvidence


def finding_neutralization_evidence_order_key(
    value: FindingNeutralizationEvidence,
) -> tuple[int, int, str, tuple[str, ...]]:
    """Order mechanism evidence by source location and copied identity."""

    return (
        value.span.start_byte,
        value.span.end_byte,
        value.mechanism,
        value.target_path,
    )
