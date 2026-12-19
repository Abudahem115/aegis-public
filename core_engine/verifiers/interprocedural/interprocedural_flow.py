"""Immutable M13.1 project argument-to-parameter result."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .call_argument_binding import CallArgumentBinding
from .interprocedural_completeness import InterproceduralCompleteness
from .interprocedural_module_provenance import InterproceduralModuleProvenance
from .interprocedural_uncertainty import InterproceduralUncertainty


@dataclass(frozen=True, slots=True)
class InterproceduralFlow:
    """Preserve exact resolved boundary bindings without security semantics."""

    interprocedural_schema_version: str
    result_id: str
    language_id: LanguageId
    call_graph_sha256: str
    completeness: InterproceduralCompleteness
    limitations: tuple[str, ...]
    modules: tuple[InterproceduralModuleProvenance, ...]
    evaluated_call_edge_ids: tuple[str, ...]
    bindings: tuple[CallArgumentBinding, ...]
    uncertainties: tuple[InterproceduralUncertainty, ...]
