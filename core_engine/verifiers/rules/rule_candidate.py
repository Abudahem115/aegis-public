"""Immutable pre-solver security-rule candidate."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class RuleCandidate:
    """Classify taint evidence without claiming a finding or solver result."""

    candidate_id: str
    rule_id: str
    rule_version: str
    cwe_id: str
    module_id: str
    function_definition_id: str
    taint_flow_id: str
    source_target_path: tuple[str, ...]
    source_span: SourceSpan
    sink_target_path: tuple[str, ...]
    sink_span: SourceSpan
    sink_argument_index: int
    evidence_definition_ids: tuple[str, ...]
    message: str
