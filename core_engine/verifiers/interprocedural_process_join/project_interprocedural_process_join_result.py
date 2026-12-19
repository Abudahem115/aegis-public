"""Immutable result for project-wide interprocedural process join."""

from dataclasses import dataclass

from ...parsers import LanguageId
from ..process_execution import ProcessPlatformProfile
from .interprocedural_process_evidence import InterproceduralProcessEvidence
from .interprocedural_process_join_completeness import (
    InterproceduralProcessJoinCompleteness,
)
from .interprocedural_process_join_uncertainty import (
    InterproceduralProcessJoinUncertainty,
)
from .interprocedural_process_match import InterproceduralProcessMatch


@dataclass(frozen=True, slots=True)
class ProjectInterproceduralProcessJoinResult:
    """Canonical result combining cross-function taint with process execution."""

    join_schema_version: str
    result_id: str
    language_id: LanguageId
    interprocedural_taint_result_id: str
    call_graph_sha256: str
    policy_id: str
    policy_version: str
    policy_sha256: str
    context_id: str
    context_version: str
    context_sha256: str
    platform_profile: ProcessPlatformProfile
    completeness: InterproceduralProcessJoinCompleteness
    limitations: tuple[str, ...]
    matches: tuple[InterproceduralProcessMatch, ...]
    evidence: tuple[InterproceduralProcessEvidence, ...]
    uncertainties: tuple[InterproceduralProcessJoinUncertainty, ...]
