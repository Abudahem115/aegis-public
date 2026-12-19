"""Fail-closed contract verification for InterproceduralProcessMatch."""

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
from .interprocedural_process_match import InterproceduralProcessMatch


def interprocedural_process_match_contract_error(match: object) -> str | None:
    """Return the first contract violation on match, or None."""

    if not isinstance(match, InterproceduralProcessMatch):
        return f"Expected InterproceduralProcessMatch, got {type(match).__name__}."
    if (
        not isinstance(match.match_id, str)
        or not match.match_id
        or "\x00" in match.match_id
    ):
        return "Process match ID is malformed."
    if (
        not isinstance(match.interprocedural_flow_id, str)
        or not match.interprocedural_flow_id
        or "\x00" in match.interprocedural_flow_id
    ):
        return "Process match flow ID is malformed."
    if (
        not isinstance(match.process_invocation_evaluation_id, str)
        or not match.process_invocation_evaluation_id
        or "\x00" in match.process_invocation_evaluation_id
    ):
        return "Process match invocation evaluation ID is malformed."
    if (
        not isinstance(match.callee_module_id, str)
        or not match.callee_module_id
        or "\x00" in match.callee_module_id
    ):
        return "Process match callee module ID is malformed."
    if (
        not isinstance(match.callee_source_sha256, str)
        or len(match.callee_source_sha256) != 64
        or any(c not in "0123456789abcdef" for c in match.callee_source_sha256)
    ):
        return "Process match callee source SHA-256 is malformed."
    if (
        not isinstance(match.sink_target_path, tuple)
        or not match.sink_target_path
        or any(
            not isinstance(p, str) or not p or "\x00" in p
            for p in match.sink_target_path
        )
    ):
        return "Process match sink target path is malformed."
    span = match.sink_span
    if not isinstance(span, SourceSpan):
        return "Process match sink span is malformed."
    if (
        any(
            isinstance(v, bool) or not isinstance(v, int) or v < 0
            for v in (
                span.start_byte,
                span.end_byte,
                span.start_line,
                span.start_column,
                span.end_line,
                span.end_column,
            )
        )
        or span.end_byte < span.start_byte
        or (span.end_line, span.end_column) < (span.start_line, span.start_column)
    ):
        return "Process match sink span values are malformed."
    if (
        isinstance(match.sink_argument_index, bool)
        or not isinstance(match.sink_argument_index, int)
        or match.sink_argument_index < 0
    ):
        return "Process match sink argument index is malformed."
    if not isinstance(match.control_kind, ProcessControlKind):
        return "Process match control kind is malformed."
    if not isinstance(match.shell_mode, ProcessShellMode):
        return "Process match shell mode is malformed."
    if not isinstance(match.arguments_shape, ProcessArgumentsShape):
        return "Process match arguments shape is malformed."
    if not isinstance(match.executable_source, ProcessExecutableSource):
        return "Process match executable source is malformed."
    if not isinstance(match.executable_resolution, ProcessExecutableResolution):
        return "Process match executable resolution is malformed."
    if not isinstance(match.completeness, InterproceduralProcessJoinCompleteness):
        return "Process match completeness is malformed."
    return None
