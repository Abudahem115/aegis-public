"""Immutable match between an interprocedural flow and a process invocation."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from ..process_execution import (
    ProcessArgumentsShape,
    ProcessControlKind,
    ProcessExecutableResolution,
    ProcessExecutableSource,
    ProcessShellMode,
)
from .interprocedural_process_join_completeness import (
    InterproceduralProcessJoinCompleteness,
)


@dataclass(frozen=True, slots=True)
class InterproceduralProcessMatch:
    """One exact match between a cross-function flow and a process invocation."""

    match_id: str
    interprocedural_flow_id: str
    process_invocation_evaluation_id: str
    callee_module_id: str
    callee_source_sha256: str
    sink_target_path: tuple[str, ...]
    sink_span: SourceSpan
    sink_argument_index: int
    control_kind: ProcessControlKind
    shell_mode: ProcessShellMode
    arguments_shape: ProcessArgumentsShape
    executable_source: ProcessExecutableSource
    executable_resolution: ProcessExecutableResolution
    completeness: InterproceduralProcessJoinCompleteness
