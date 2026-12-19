"""Fail-closed contract verification for InterproceduralProcessEvidence."""

from ...parsers import SourceSpan
from ..process_execution import (
    ProcessArgumentsShape,
    ProcessControlKind,
    ProcessExecutableResolution,
    ProcessExecutableSource,
    ProcessPlatformProfile,
    ProcessShellMode,
)
from .interprocedural_process_evidence import InterproceduralProcessEvidence
from .interprocedural_process_join_completeness import (
    InterproceduralProcessJoinCompleteness,
)


def interprocedural_process_evidence_contract_error(
    evidence: object,
) -> str | None:
    """Return the first contract violation on evidence, or None."""

    if not isinstance(evidence, InterproceduralProcessEvidence):
        return (
            f"Expected InterproceduralProcessEvidence, got {type(evidence).__name__}."
        )
    for field_name, value in (
        ("evidence_id", evidence.evidence_id),
        ("upstream_taint_flow_id", evidence.upstream_taint_flow_id),
        ("interprocedural_taint_flow_id", evidence.interprocedural_taint_flow_id),
        ("interprocedural_taint_seed_id", evidence.interprocedural_taint_seed_id),
        ("process_match_id", evidence.process_match_id),
        (
            "process_invocation_evaluation_id",
            evidence.process_invocation_evaluation_id,
        ),
        ("caller_module_id", evidence.caller_module_id),
        ("caller_definition_id", evidence.caller_definition_id),
        ("call_edge_id", evidence.call_edge_id),
        ("call_site_id", evidence.call_site_id),
        ("binding_id", evidence.binding_id),
        ("parameter_id", evidence.parameter_id),
        ("parameter_name", evidence.parameter_name),
        ("parameter_definition_id", evidence.parameter_definition_id),
        ("callee_module_id", evidence.callee_module_id),
        ("callee_definition_id", evidence.callee_definition_id),
        ("context_id", evidence.context_id),
        ("context_version", evidence.context_version),
    ):
        if not isinstance(value, str) or not value or "\x00" in value:
            return f"Process evidence field {field_name!r} is malformed."
    for field_name, sha in (
        ("caller_source_sha256", evidence.caller_source_sha256),
        ("callee_source_sha256", evidence.callee_source_sha256),
        ("context_sha256", evidence.context_sha256),
    ):
        if (
            not isinstance(sha, str)
            or len(sha) != 64
            or any(c not in "0123456789abcdef" for c in sha)
        ):
            return f"Process evidence field {field_name!r} is not a valid SHA-256."
    for field_name, path in (
        ("source_target_path", evidence.source_target_path),
        ("sink_target_path", evidence.sink_target_path),
    ):
        if (
            not isinstance(path, tuple)
            or not path
            or any(not isinstance(p, str) or not p or "\x00" in p for p in path)
        ):
            return f"Process evidence field {field_name!r} is malformed."
    if not isinstance(evidence.callee_definition_chain, tuple) or any(
        not isinstance(d, str) or not d or "\x00" in d
        for d in evidence.callee_definition_chain
    ):
        return "Process evidence callee definition chain is malformed."
    for field_name, span in (
        ("source_span", evidence.source_span),
        ("parameter_span", evidence.parameter_span),
        ("sink_span", evidence.sink_span),
    ):
        if not isinstance(span, SourceSpan):
            return f"Process evidence field {field_name!r} is not a SourceSpan."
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
            return f"Process evidence field {field_name!r} span values are malformed."
    if (
        isinstance(evidence.sink_argument_index, bool)
        or not isinstance(evidence.sink_argument_index, int)
        or evidence.sink_argument_index < 0
    ):
        return "Process evidence sink argument index is malformed."
    if not isinstance(evidence.control_kind, ProcessControlKind):
        return "Process evidence control kind is malformed."
    if not isinstance(evidence.shell_mode, ProcessShellMode):
        return "Process evidence shell mode is malformed."
    if not isinstance(evidence.arguments_shape, ProcessArgumentsShape):
        return "Process evidence arguments shape is malformed."
    if not isinstance(evidence.executable_source, ProcessExecutableSource):
        return "Process evidence executable source is malformed."
    if not isinstance(evidence.executable_resolution, ProcessExecutableResolution):
        return "Process evidence executable resolution is malformed."
    if not isinstance(evidence.platform_profile, ProcessPlatformProfile):
        return "Process evidence platform profile is malformed."
    if not isinstance(evidence.completeness, InterproceduralProcessJoinCompleteness):
        return "Process evidence completeness is malformed."
    return None
