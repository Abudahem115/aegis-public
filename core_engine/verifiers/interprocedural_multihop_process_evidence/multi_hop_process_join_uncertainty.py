"""Immutable uncertainty for one terminal multi-hop flow that yielded no evidence."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .multi_hop_process_join_uncertainty_reason import (
    MultiHopProcessJoinUncertaintyReason,
)


@dataclass(frozen=True, slots=True)
class MultiHopProcessJoinUncertainty:
    """Explain why one terminal MultiHopFlow produced no MultiHopProcessEvidence."""

    uncertainty_id: str
    multi_hop_flow_id: str
    reason: MultiHopProcessJoinUncertaintyReason
    sink_module_id: str
    sink_definition_id: str
    sink_span: SourceSpan
