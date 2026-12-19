"""Immutable result of one local front-end pipeline execution."""

from dataclasses import dataclass

from core_engine.parsers import CallGraph, LanguageId, ProjectModule
from core_engine.validation import FileSnapshot
from core_engine.verifiers.project_verification import ProjectVerificationResult

from .pipeline_stage import PipelineStage


@dataclass(frozen=True, slots=True)
class FrontendResult:
    """Carry validated facts without introducing CLI logic into the engine."""

    project_root: str
    language_id: LanguageId
    completed_stage: PipelineStage
    relative_paths: tuple[str, ...]
    snapshots: tuple[FileSnapshot, ...]
    modules: tuple[ProjectModule, ...]
    call_graph: CallGraph | None
    warnings: tuple[str, ...]
    verification_result: ProjectVerificationResult | None = None
    parse_cache_hits: int = 0
    parse_cache_misses: int = 0
