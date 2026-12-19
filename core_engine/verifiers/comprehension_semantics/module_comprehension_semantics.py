"""Immutable comprehension semantics collection for one module."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .comprehension_completeness import ComprehensionCompleteness
from .function_comprehension_semantics import FunctionComprehensionSemantics


@dataclass(frozen=True, slots=True)
class ModuleComprehensionSemantics:
    """Explicit comprehension semantic facts and provenance for an entire module."""

    schema_version: str
    result_id: str
    language_id: LanguageId
    module_id: str
    source_sha256: str
    functions: tuple[FunctionComprehensionSemantics, ...]
    completeness: ComprehensionCompleteness
    limitations: tuple[str, ...]
    resource_policy_sha256: str
