"""Immutable declared model scope for one local finding."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .analysis_bound import AnalysisBound


@dataclass(frozen=True, slots=True)
class FindingScope:
    """Preserve versions, target context, bounds, and residual limitations."""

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
    taint_schema_version: str
    rule_result_schema_version: str
    path_constraint_schema_version: str
    path_encoding_profile: str
    violation_constraint_schema_version: str
    violation_encoding_profile: str
    neutralization_schema_version: str
    neutralization_profile_id: str
    neutralization_profile_version: str
    neutralization_outcome: str
    analysis_context_kind: str
    analysis_context_id: str
    analysis_context_version: str
    analysis_context_sha256: str
    shell_profile: str | None
    analysis_bounds_profile_id: str
    analysis_bounds_profile_version: str
    analysis_bounds_sha256: str
    analysis_bounds: tuple[AnalysisBound, ...]
    limitations: tuple[str, ...]
