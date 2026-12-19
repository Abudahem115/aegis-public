"""Immutable state representation for multi-hop traversal worklist."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .interprocedural_call_chain import InterproceduralCallChain
from .interprocedural_direction import InterproceduralDirection
from .multi_hop_completeness import MultiHopCompleteness
from .multi_hop_intrinsic_reason import MultiHopIntrinsicReason


@dataclass(frozen=True, slots=True)
class MultiHopState:
    """Worklist state holding location, seed signature, chain, and provenance."""

    state_id: str
    current_module_id: str
    current_definition_id: str
    seed_signature: str
    direction: InterproceduralDirection
    call_chain: InterproceduralCallChain
    hop_count: int
    readiness_id: str
    completeness: MultiHopCompleteness
    intrinsic_uncertainty_reasons: tuple[MultiHopIntrinsicReason, ...]
    semantic_uncertainty_reasons: tuple[str, ...]
    source_provenance: str
    analysis_context_digest: str
    policy_version: str
    origin_module_id: str
    origin_definition_id: str
    origin_source_span: SourceSpan
    origin_source_target_path: tuple[str, ...]
    seed_definition_ids: tuple[str, ...]
    direct_taint_spans: tuple[SourceSpan, ...]
