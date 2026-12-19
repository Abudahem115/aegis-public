"""Immutable copied source-to-sink and satisfying-path evidence."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .finding_neutralization_evidence import FindingNeutralizationEvidence
from .finding_path_literal import FindingPathLiteral


@dataclass(frozen=True, slots=True)
class FindingEvidence:
    """Preserve candidate data flow and the canonical satisfying CFG path."""

    evidence_schema_version: str
    module_id: str
    function_definition_id: str
    taint_flow_id: str
    source_target_path: tuple[str, ...]
    source_span: SourceSpan
    sink_target_path: tuple[str, ...]
    sink_span: SourceSpan
    sink_argument_index: int
    definition_ids: tuple[str, ...]
    witness_path_id: str
    witness_cfg_node_ids: tuple[str, ...]
    witness_edge_kinds: tuple[str, ...]
    witness_literals: tuple[FindingPathLiteral, ...]
    neutralization_evidence: tuple[FindingNeutralizationEvidence, ...]
