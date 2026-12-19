"""Immutable semantic classification of one process invocation."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .process_arguments_shape import ProcessArgumentsShape
from .process_control_kind import ProcessControlKind
from .process_executable_resolution import ProcessExecutableResolution
from .process_executable_source import ProcessExecutableSource
from .process_execution_completeness import ProcessExecutionCompleteness
from .process_invocation_api import ProcessInvocationAPI
from .process_shell_mode import ProcessShellMode
from .process_taint_evidence import ProcessTaintEvidence


@dataclass(frozen=True, slots=True)
class ProcessInvocationEvaluation:
    """Distinguish effective shell, program selection, and argv control."""

    invocation_schema_version: str
    evaluation_id: str
    function_definition_id: str
    target_path: tuple[str, ...]
    span: SourceSpan
    api: ProcessInvocationAPI
    shell_mode: ProcessShellMode
    arguments_shape: ProcessArgumentsShape
    executable_source: ProcessExecutableSource
    executable_resolution: ProcessExecutableResolution
    completeness: ProcessExecutionCompleteness
    control_kinds: tuple[ProcessControlKind, ...]
    evidence: tuple[ProcessTaintEvidence, ...]
    reason_codes: tuple[str, ...]
