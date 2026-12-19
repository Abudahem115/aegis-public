"""Deterministic SHA-256 ID generator for MultiHopProcessJoinUncertainty."""

import json
from hashlib import sha256

from ...parsers import SourceSpan
from .multi_hop_process_join_uncertainty_reason import (
    MultiHopProcessJoinUncertaintyReason,
)


def multi_hop_process_join_uncertainty_id(
    multi_hop_flow_id: str,
    reason: MultiHopProcessJoinUncertaintyReason,
    sink_module_id: str,
    sink_definition_id: str,
    sink_span: SourceSpan,
) -> str:
    """Generate canonical SHA-256 identifier for MultiHopProcessJoinUncertainty."""

    payload = {
        "multi_hop_flow_id": multi_hop_flow_id,
        "reason": reason.value,
        "sink_module_id": sink_module_id,
        "sink_definition_id": sink_definition_id,
        "sink_span": [
            sink_span.start_byte,
            sink_span.end_byte,
            sink_span.start_line,
            sink_span.start_column,
            sink_span.end_line,
            sink_span.end_column,
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
