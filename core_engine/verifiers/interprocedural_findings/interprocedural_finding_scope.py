"""Immutable declared model scope for one interprocedural local finding."""

from dataclasses import dataclass

from ...parsers import LanguageId
from ..contracts import AnalysisBound


@dataclass(frozen=True, slots=True)
class InterproceduralFindingScope:
    """Preserve versions, cross-function provenance, bounds, and limitations."""

    scope_schema_version: str
    language_id: LanguageId
    source_sha256: str
    rule_schema_version: str
    policy_schema_version: str
    policy_id: str
    policy_version: str
    policy_sha256: str
    cfg_schema_version: str
    data_flow_schema_version: str
    rule_result_schema_version: str
    multi_hop_schema_version: str
    multi_hop_result_id: str
    call_chain_hop_count: int
    terminal_seed_kind: str
    path_constraint_schema_version: str
    path_encoding_profile: str
    violation_constraint_schema_version: str
    violation_encoding_profile: str
    neutralization_schema_version: str
    neutralization_profile_id: str
    neutralization_profile_version: str
    neutralization_outcome: str
    command_context_id: str
    command_context_version: str
    command_context_sha256: str
    shell_profile: str
    analysis_bounds_profile_id: str
    analysis_bounds_profile_version: str
    analysis_bounds_sha256: str
    analysis_bounds: tuple[AnalysisBound, ...]
    limitations: tuple[str, ...]
