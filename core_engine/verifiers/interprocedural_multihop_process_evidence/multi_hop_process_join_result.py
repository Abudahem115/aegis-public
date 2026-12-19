"""Immutable project-wide result joining multi-hop taint flows to process evidence."""

from dataclasses import dataclass

from .multi_hop_process_evidence import MultiHopProcessEvidence
from .multi_hop_process_join_completeness import MultiHopProcessJoinCompleteness
from .multi_hop_process_join_uncertainty import MultiHopProcessJoinUncertainty


@dataclass(frozen=True, slots=True)
class MultiHopProcessJoinResult:
    """Canonical result matching every terminal MultiHopFlow to process evidence."""

    schema_version: str
    result_id: str
    multi_hop_result_id: str
    evidence: tuple[MultiHopProcessEvidence, ...]
    uncertainties: tuple[MultiHopProcessJoinUncertainty, ...]
    completeness: MultiHopProcessJoinCompleteness
    limitations: tuple[str, ...]
