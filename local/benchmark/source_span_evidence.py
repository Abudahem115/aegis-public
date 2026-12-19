"""Serialize one SourceSpan as explicit coordinates, never source text."""

from typing import Any

from core_engine.parsers import SourceSpan


def source_span_evidence(span: SourceSpan) -> dict[str, Any]:
    """Return the six span coordinates and nothing else."""

    return {
        "start_byte": span.start_byte,
        "end_byte": span.end_byte,
        "start_line": span.start_line,
        "start_column": span.start_column,
        "end_line": span.end_line,
        "end_column": span.end_column,
    }
