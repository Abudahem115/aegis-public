"""Immutable exception semantics collection for one module."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .exception_boundary_completeness import ExceptionBoundaryCompleteness
from .function_exception_semantics import FunctionExceptionSemantics


@dataclass(frozen=True, slots=True)
class ModuleExceptionSemantics:
    """Explicit exception semantic boundaries and provenance for an entire module."""

    schema_version: str
    result_id: str
    language_id: LanguageId
    module_id: str
    source_sha256: str
    functions: tuple[FunctionExceptionSemantics, ...]
    completeness: ExceptionBoundaryCompleteness
    limitations: tuple[str, ...]
    resource_policy_sha256: str
