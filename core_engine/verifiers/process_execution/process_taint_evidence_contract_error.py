"""Fail-closed checks for copied process taint evidence."""

from ...parsers import SourceSpan
from .process_control_kind import ProcessControlKind
from .process_taint_evidence import ProcessTaintEvidence


def process_taint_evidence_contract_error(evidence: object) -> str | None:
    """Return the first malformed evidence property, or None."""

    if not isinstance(evidence, ProcessTaintEvidence):
        return f"Expected ProcessTaintEvidence, got {type(evidence).__name__}."
    if (
        not isinstance(evidence.taint_flow_id, str)
        or not evidence.taint_flow_id
        or "\x00" in evidence.taint_flow_id
        or not isinstance(evidence.source_target_path, tuple)
        or not evidence.source_target_path
        or any(
            not isinstance(part, str) or not part or "\x00" in part
            for part in evidence.source_target_path
        )
        or not isinstance(evidence.source_span, SourceSpan)
        or isinstance(evidence.sink_argument_index, bool)
        or not isinstance(evidence.sink_argument_index, int)
        or evidence.sink_argument_index < 0
        or (
            evidence.argv_index is not None
            and (
                isinstance(evidence.argv_index, bool)
                or not isinstance(evidence.argv_index, int)
                or evidence.argv_index < 0
            )
        )
        or not isinstance(evidence.control_kind, ProcessControlKind)
        or not isinstance(evidence.definition_chain, tuple)
        or any(
            not isinstance(value, str) or not value or "\x00" in value
            for value in evidence.definition_chain
        )
    ):
        return (
            "Process taint evidence identity, role, or definition chain is malformed."
        )
    span = evidence.source_span
    if (
        any(
            isinstance(value, bool) or not isinstance(value, int) or value < 0
            for value in (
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
        return "Process taint evidence source span is malformed."
    return None
