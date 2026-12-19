"""Immutable semantic readiness evaluation for an entire module."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .function_semantic_readiness import FunctionSemanticReadiness
from .semantic_readiness_completeness import SemanticReadinessCompleteness


@dataclass(frozen=True, slots=True)
class ModuleSemanticReadiness:
    """Aggregated semantic readiness facts and provenance for an entire module."""

    schema_version: str
    result_id: str
    language_id: LanguageId
    module_id: str
    source_sha256: str
    functions: tuple[FunctionSemanticReadiness, ...]
    completeness: SemanticReadinessCompleteness
    limitations: tuple[str, ...]
    component_versions: tuple[str, ...]
    resource_policy_sha256: str
