"""Immutable taint result for one function."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .taint_completeness import TaintCompleteness
from .taint_flow import TaintFlow
from .unsupported_taint import UnsupportedTaint


@dataclass(frozen=True, slots=True)
class FunctionTaint:
    """Bounded possible flows for one function data-flow result."""

    module_id: str
    definition_id: str
    source_sha256: str
    span: SourceSpan
    completeness: TaintCompleteness
    flows: tuple[TaintFlow, ...]
    unsupported: tuple[UnsupportedTaint, ...]
