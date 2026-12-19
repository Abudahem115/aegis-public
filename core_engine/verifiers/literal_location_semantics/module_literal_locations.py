"""Immutable literal location collection for one module."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .function_literal_locations import FunctionLiteralLocations
from .literal_location_completeness import LiteralLocationCompleteness


@dataclass(frozen=True, slots=True)
class ModuleLiteralLocations:
    """Explicit literal location facts, flows, and provenance for an entire module."""

    schema_version: str
    result_id: str
    language_id: LanguageId
    module_id: str
    source_sha256: str
    functions: tuple[FunctionLiteralLocations, ...]
    completeness: LiteralLocationCompleteness
    limitations: tuple[str, ...]
    resource_policy_sha256: str
