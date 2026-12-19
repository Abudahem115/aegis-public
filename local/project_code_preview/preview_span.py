"""Bound coordinates without pretending the wire projection contains source."""

from typing import Any

from core_engine.parsers.limits import MAX_PROJECT_SOURCE_BYTES
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .preview_integer import preview_integer
from .preview_object import preview_object


def preview_span(value: object) -> dict[str, Any]:
    span = preview_object(
        value,
        {
            "start_byte",
            "end_byte",
            "start_line",
            "start_column",
            "end_line",
            "end_column",
        },
    )
    for coordinate in span.values():
        preview_integer(coordinate, MAX_PROJECT_SOURCE_BYTES)
    if (
        span["end_byte"] <= span["start_byte"]
        or (span["end_line"], span["end_column"])
        <= (span["start_line"], span["start_column"])
        or span["end_line"] - span["start_line"] > span["end_byte"] - span["start_byte"]
        or (
            span["end_line"] == span["start_line"]
            and span["end_column"] - span["start_column"]
            != span["end_byte"] - span["start_byte"]
        )
    ):
        raise SandboxExecutionError("Project-code preview span is inconsistent.")
    return span
