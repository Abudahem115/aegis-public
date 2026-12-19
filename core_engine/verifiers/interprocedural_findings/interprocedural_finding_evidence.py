"""Immutable copied cross-function source-to-sink and satisfying-path evidence."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from ..contracts import FindingNeutralizationEvidence, FindingPathLiteral
from ..interprocedural_multihop import InterproceduralCallChain


@dataclass(frozen=True, slots=True)
class InterproceduralFindingEvidence:
    """Preserve the full cross-function call chain and canonical satisfying CFG path."""

    evidence_schema_version: str
    source_module_id: str
    source_definition_id: str
    source_span: SourceSpan
    source_target_path: tuple[str, ...]
    sink_module_id: str
    sink_definition_id: str
    sink_span: SourceSpan
    sink_target_path: tuple[str, ...]
    sink_argument_index: int
    call_chain: InterproceduralCallChain
    terminal_seed_definition_ids: tuple[str, ...]
    witness_path_id: str
    witness_cfg_node_ids: tuple[str, ...]
    witness_edge_kinds: tuple[str, ...]
    witness_literals: tuple[FindingPathLiteral, ...]
    neutralization_evidence: tuple[FindingNeutralizationEvidence, ...]
