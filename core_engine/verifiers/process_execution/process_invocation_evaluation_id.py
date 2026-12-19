"""Canonical identity for one process-invocation evaluation."""

import hashlib
import json

from .process_invocation_evaluation import ProcessInvocationEvaluation


def process_invocation_evaluation_id(
    evaluation: ProcessInvocationEvaluation,
) -> str:
    """Digest every semantic field except the identity being derived."""

    payload = json.dumps(
        {
            "api": evaluation.api.value,
            "arguments_shape": evaluation.arguments_shape.value,
            "completeness": evaluation.completeness.value,
            "control_kinds": [value.value for value in evaluation.control_kinds],
            "evidence": [
                {
                    "argv_index": value.argv_index,
                    "control_kind": value.control_kind.value,
                    "definition_chain": value.definition_chain,
                    "sink_argument_index": value.sink_argument_index,
                    "source_span": [
                        value.source_span.start_byte,
                        value.source_span.end_byte,
                        value.source_span.start_line,
                        value.source_span.start_column,
                        value.source_span.end_line,
                        value.source_span.end_column,
                    ],
                    "source_target_path": value.source_target_path,
                    "taint_flow_id": value.taint_flow_id,
                }
                for value in evaluation.evidence
            ],
            "executable_resolution": evaluation.executable_resolution.value,
            "executable_source": evaluation.executable_source.value,
            "function_definition_id": evaluation.function_definition_id,
            "invocation_schema_version": evaluation.invocation_schema_version,
            "reason_codes": evaluation.reason_codes,
            "shell_mode": evaluation.shell_mode.value,
            "span": [
                evaluation.span.start_byte,
                evaluation.span.end_byte,
                evaluation.span.start_line,
                evaluation.span.start_column,
                evaluation.span.end_line,
                evaluation.span.end_column,
            ],
            "target_path": evaluation.target_path,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"process-invocation:{hashlib.sha256(payload).hexdigest()}"
