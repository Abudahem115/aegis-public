"""Copied taint evidence assigned to one process-execution role."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .process_control_kind import ProcessControlKind


@dataclass(frozen=True, slots=True)
class ProcessTaintEvidence:
    """Preserve an upstream flow and its classified process operand."""

    taint_flow_id: str
    source_target_path: tuple[str, ...]
    source_span: SourceSpan
    sink_argument_index: int
    argv_index: int | None
    control_kind: ProcessControlKind
    definition_chain: tuple[str, ...]
