"""Canonical deterministic ID for InterproceduralProcessMatch."""

import hashlib
import json

from .interprocedural_process_match import InterproceduralProcessMatch


def interprocedural_process_match_id(match: InterproceduralProcessMatch) -> str:
    """Return a deterministic hash ID for one process match."""

    payload = json.dumps(
        {
            "arguments_shape": match.arguments_shape.value,
            "callee_module_id": match.callee_module_id,
            "callee_source_sha256": match.callee_source_sha256,
            "completeness": match.completeness.value,
            "control_kind": match.control_kind.value,
            "executable_resolution": match.executable_resolution.value,
            "executable_source": match.executable_source.value,
            "interprocedural_flow_id": match.interprocedural_flow_id,
            "process_invocation_evaluation_id": (
                match.process_invocation_evaluation_id
            ),
            "shell_mode": match.shell_mode.value,
            "sink_argument_index": match.sink_argument_index,
            "sink_span": [
                match.sink_span.start_byte,
                match.sink_span.end_byte,
                match.sink_span.start_line,
                match.sink_span.start_column,
                match.sink_span.end_line,
                match.sink_span.end_column,
            ],
            "sink_target_path": list(match.sink_target_path),
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"interprocedural-process-match:{hashlib.sha256(payload).hexdigest()}"
