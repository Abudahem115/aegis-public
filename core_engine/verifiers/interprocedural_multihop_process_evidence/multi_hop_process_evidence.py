"""Immutable evidence binding one terminal multi-hop taint flow to one process invocation."""

from dataclasses import dataclass

from ..interprocedural_multihop import MultiHopFlow
from ..process_execution import ProcessInvocationEvaluation
from .multi_hop_process_evidence_completeness import (
    MultiHopProcessEvidenceCompleteness,
)


@dataclass(frozen=True, slots=True)
class MultiHopProcessEvidence:
    """Bind one terminal MultiHopFlow to its exact matching ProcessInvocationEvaluation."""

    evidence_id: str
    multi_hop_flow: MultiHopFlow
    process_invocation: ProcessInvocationEvaluation
    process_module_id: str
    process_source_sha256: str
    process_context_sha256: str
    completeness: MultiHopProcessEvidenceCompleteness
