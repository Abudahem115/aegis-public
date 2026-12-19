"""Immutable result of project-level multi-hop interprocedural taint analysis."""

from dataclasses import dataclass

from .multi_hop_completeness import MultiHopCompleteness
from .multi_hop_cycle_evidence import MultiHopCycleEvidence
from .multi_hop_flow import MultiHopFlow
from .multi_hop_intrinsic_reason import MultiHopIntrinsicReason


@dataclass(frozen=True, slots=True)
class ProjectMultiHopTaint:
    """Project-wide multi-hop taint results with flows, cycle proofs, and provenance."""

    schema_version: str
    result_id: str
    flows: tuple[MultiHopFlow, ...]
    cycles: tuple[MultiHopCycleEvidence, ...]
    completeness: MultiHopCompleteness
    intrinsic_uncertainty_reasons: tuple[MultiHopIntrinsicReason, ...]
    semantic_uncertainty_reasons: tuple[str, ...]
    limitations: tuple[str, ...]
    resource_policy_sha256: str
