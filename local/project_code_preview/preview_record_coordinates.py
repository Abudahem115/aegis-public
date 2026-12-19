"""Check bounded relative locations and observable path ownership."""

from typing import Any

from core_engine.verifiers.interprocedural_multihop.limits import (
    MAX_INTERPROCEDURAL_DEPTH,
)
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .preview_digest import preview_digest
from .preview_integer import preview_integer
from .preview_list import preview_list
from .preview_object import preview_object
from .preview_relative_path import preview_relative_path
from .preview_span import preview_span
from .preview_text import preview_text


def preview_record_coordinates(record: dict[str, Any]) -> None:
    source = preview_object(
        record["source"], {"path", "definition_id", "span", "source_sha256"}
    )
    sink = preview_object(
        record["sink"],
        {
            "path",
            "definition_id",
            "span",
            "source_sha256",
            "target",
            "argument_index",
            "argument_span",
        },
    )
    for endpoint in (source, sink):
        preview_relative_path(endpoint["path"])
        preview_text(endpoint["definition_id"])
        preview_digest(endpoint["source_sha256"])
        preview_span(endpoint["span"])
    if sink["target"] not in (["eval"], ["exec"]):
        raise SandboxExecutionError(
            "Project-code preview has an unexpected sink target."
        )
    preview_integer(sink["argument_index"], 200_000)
    argument = sink["argument_span"]
    if argument is not None:
        span = preview_span(argument)
        if (
            span["start_byte"] < sink["span"]["start_byte"]
            or span["end_byte"] > sink["span"]["end_byte"]
            or (span["start_line"], span["start_column"])
            < (sink["span"]["start_line"], sink["span"]["start_column"])
            or (span["end_line"], span["end_column"])
            > (sink["span"]["end_line"], sink["span"]["end_column"])
        ):
            raise SandboxExecutionError(
                "Project-code preview argument escapes its sink span."
            )
    chain = preview_list(record["call_chain"], MAX_INTERPROCEDURAL_DEPTH)
    current = (source["path"], source["definition_id"])
    conclusive_prefix = record["path_evaluation"]["solver_result"] != "unknown"
    for item in chain:
        hop = preview_object(
            item,
            {
                "hop_id",
                "from_path",
                "from_definition_id",
                "to_path",
                "to_definition_id",
                "direction",
                "call_span",
            },
        )
        preview_digest(hop["hop_id"])
        for key in ("from_path", "to_path"):
            preview_relative_path(hop[key])
        for key in ("from_definition_id", "to_definition_id"):
            preview_text(hop[key])
        preview_span(hop["call_span"])
        if hop["direction"] not in ("CALLER_TO_CALLEE", "CALLEE_TO_CALLER"):
            raise SandboxExecutionError(
                "Project-code preview hop direction is invalid."
            )
        if conclusive_prefix and (
            hop["direction"] != "CALLER_TO_CALLEE"
            or current != (hop["from_path"], hop["from_definition_id"])
        ):
            raise SandboxExecutionError(
                "A decided preview prefix needs contiguous forward hops."
            )
        current = (hop["to_path"], hop["to_definition_id"])
    if conclusive_prefix and (
        current != (sink["path"], sink["definition_id"])
        or source["definition_id"] == "<module>"
        or sink["definition_id"] == "<module>"
        or sink["argument_index"] != 0
        or argument is None
        or record["identity_status"] != "IDENTITY_BOUND"
    ):
        raise SandboxExecutionError(
            "A decided preview prefix lacks its operand ownership."
        )
