"""Immutable dynamic semantics collection for one module."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .dynamic_boundary_completeness import DynamicBoundaryCompleteness
from .function_dynamic_semantics import FunctionDynamicSemantics


@dataclass(frozen=True, slots=True)
class ModuleDynamicSemantics:
    """Explicit dynamic semantic boundaries and provenance for an entire module."""

    schema_version: str
    result_id: str
    language_id: LanguageId
    module_id: str
    source_sha256: str
    functions: tuple[FunctionDynamicSemantics, ...]
    completeness: DynamicBoundaryCompleteness
    limitations: tuple[str, ...]
    resource_policy_sha256: str
