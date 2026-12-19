"""Immutable cross-function path from source to classified process invocation."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from ..process_execution import (
    ProcessArgumentsShape,
    ProcessControlKind,
    ProcessExecutableResolution,
    ProcessExecutableSource,
    ProcessPlatformProfile,
    ProcessShellMode,
)
from .interprocedural_process_join_completeness import (
    InterproceduralProcessJoinCompleteness,
)


@dataclass(frozen=True, slots=True)
class InterproceduralProcessEvidence:
    """Full cross-boundary evidence joining caller taint to process context."""

    evidence_id: str
    upstream_taint_flow_id: str
    interprocedural_taint_flow_id: str
    interprocedural_taint_seed_id: str
    process_match_id: str
    process_invocation_evaluation_id: str
    caller_module_id: str
    caller_source_sha256: str
    caller_definition_id: str
    source_target_path: tuple[str, ...]
    source_span: SourceSpan
    call_edge_id: str
    call_site_id: str
    binding_id: str
    parameter_id: str
    parameter_name: str
    parameter_span: SourceSpan
    parameter_definition_id: str
    callee_module_id: str
    callee_source_sha256: str
    callee_definition_id: str
    callee_definition_chain: tuple[str, ...]
    sink_target_path: tuple[str, ...]
    sink_span: SourceSpan
    sink_argument_index: int
    control_kind: ProcessControlKind
    shell_mode: ProcessShellMode
    arguments_shape: ProcessArgumentsShape
    executable_source: ProcessExecutableSource
    executable_resolution: ProcessExecutableResolution
    platform_profile: ProcessPlatformProfile
    context_id: str
    context_version: str
    context_sha256: str
    completeness: InterproceduralProcessJoinCompleteness
