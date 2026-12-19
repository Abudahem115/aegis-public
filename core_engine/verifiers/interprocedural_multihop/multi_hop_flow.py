"""Immutable multi-hop taint flow connecting source to sink across call chains."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .interprocedural_call_chain import InterproceduralCallChain
from .multi_hop_completeness import MultiHopCompleteness
from .multi_hop_intrinsic_reason import MultiHopIntrinsicReason


@dataclass(frozen=True, slots=True)
class MultiHopFlow:
    """End-to-end multi-hop taint flow with full call chain evidence."""

    flow_id: str
    source_module_id: str
    source_definition_id: str
    source_span: SourceSpan
    source_target_path: tuple[str, ...]
    sink_module_id: str
    sink_definition_id: str
    sink_span: SourceSpan
    sink_target_path: tuple[str, ...]
    sink_argument_index: int
    terminal_seed_definition_ids: tuple[str, ...]
    terminal_seed_spans: tuple[SourceSpan, ...]
    call_chain: InterproceduralCallChain
    completeness: MultiHopCompleteness
    intrinsic_uncertainty_reasons: tuple[MultiHopIntrinsicReason, ...]
    semantic_uncertainty_reasons: tuple[str, ...]
    evidence_chain: tuple[str, ...]
