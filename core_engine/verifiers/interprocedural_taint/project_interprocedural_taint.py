"""Immutable M13.2 project security-bridge result."""

from dataclasses import dataclass

from ...parsers import LanguageId
from .interprocedural_taint_completeness import (
    InterproceduralTaintCompleteness,
)
from .interprocedural_taint_flow import InterproceduralTaintFlow
from .interprocedural_taint_seed import InterproceduralTaintSeed
from .interprocedural_taint_uncertainty import InterproceduralTaintUncertainty


@dataclass(frozen=True, slots=True)
class ProjectInterproceduralTaint:
    """Preserve selected bindings, parameter seeds, flows, and uncertainty."""

    interprocedural_taint_schema_version: str
    result_id: str
    language_id: LanguageId
    interprocedural_flow_id: str
    call_graph_sha256: str
    policy_id: str
    policy_version: str
    policy_sha256: str
    selected_binding_ids: tuple[str, ...]
    completeness: InterproceduralTaintCompleteness
    limitations: tuple[str, ...]
    seeds: tuple[InterproceduralTaintSeed, ...]
    flows: tuple[InterproceduralTaintFlow, ...]
    uncertainties: tuple[InterproceduralTaintUncertainty, ...]
