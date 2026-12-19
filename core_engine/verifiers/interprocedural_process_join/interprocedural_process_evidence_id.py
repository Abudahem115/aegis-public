"""Canonical deterministic ID for InterproceduralProcessEvidence."""

import hashlib
import json

from .interprocedural_process_evidence import InterproceduralProcessEvidence


def interprocedural_process_evidence_id(
    evidence: InterproceduralProcessEvidence,
) -> str:
    """Return a deterministic hash ID for one cross-boundary process evidence."""

    # Split across multiple statements (rather than one large dict literal) so
    # the accumulated postfix-operation count per logical statement stays
    # under the closed parser's MAX_PYTHON_POSTFIX_OPERATIONS gate.
    payload: dict[str, object] = {}
    payload.update(
        {
            "arguments_shape": evidence.arguments_shape.value,
            "binding_id": evidence.binding_id,
            "call_edge_id": evidence.call_edge_id,
            "call_site_id": evidence.call_site_id,
            "callee_definition_chain": list(evidence.callee_definition_chain),
            "callee_definition_id": evidence.callee_definition_id,
            "callee_module_id": evidence.callee_module_id,
            "callee_source_sha256": evidence.callee_source_sha256,
        }
    )
    payload.update(
        {
            "caller_definition_id": evidence.caller_definition_id,
            "caller_module_id": evidence.caller_module_id,
            "caller_source_sha256": evidence.caller_source_sha256,
            "completeness": evidence.completeness.value,
            "context_id": evidence.context_id,
            "context_sha256": evidence.context_sha256,
            "context_version": evidence.context_version,
            "control_kind": evidence.control_kind.value,
        }
    )
    payload.update(
        {
            "executable_resolution": evidence.executable_resolution.value,
            "executable_source": evidence.executable_source.value,
            "interprocedural_taint_flow_id": evidence.interprocedural_taint_flow_id,
            "interprocedural_taint_seed_id": evidence.interprocedural_taint_seed_id,
            "parameter_definition_id": evidence.parameter_definition_id,
            "parameter_id": evidence.parameter_id,
            "parameter_name": evidence.parameter_name,
            "platform_profile": evidence.platform_profile.value,
        }
    )
    payload.update(
        {
            "process_invocation_evaluation_id": (
                evidence.process_invocation_evaluation_id
            ),
            "process_match_id": evidence.process_match_id,
            "shell_mode": evidence.shell_mode.value,
            "sink_argument_index": evidence.sink_argument_index,
            "sink_target_path": list(evidence.sink_target_path),
            "source_target_path": list(evidence.source_target_path),
            "upstream_taint_flow_id": evidence.upstream_taint_flow_id,
        }
    )

    parameter_span = evidence.parameter_span
    payload["parameter_span"] = [
        parameter_span.start_byte,
        parameter_span.end_byte,
        parameter_span.start_line,
        parameter_span.start_column,
        parameter_span.end_line,
        parameter_span.end_column,
    ]
    sink_span = evidence.sink_span
    payload["sink_span"] = [
        sink_span.start_byte,
        sink_span.end_byte,
        sink_span.start_line,
        sink_span.start_column,
        sink_span.end_line,
        sink_span.end_column,
    ]
    source_span = evidence.source_span
    payload["source_span"] = [
        source_span.start_byte,
        source_span.end_byte,
        source_span.start_line,
        source_span.start_column,
        source_span.end_line,
        source_span.end_column,
    ]

    encoded = json.dumps(
        payload,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    return f"interprocedural-process-evidence:{digest}"
