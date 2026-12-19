"""Native-free provenance for every considered canonical process operand."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .process_operand_type import ProcessOperandType


@dataclass(frozen=True, slots=True)
class ProcessOperandTypeEvidence:
    function_definition_id: str | None
    target_path: tuple[str, ...]
    call_span: SourceSpan
    operand_span: SourceSpan | None
    operand_type: ProcessOperandType
    reaching_definition_ids: tuple[str, ...]
    dependency_spans: tuple[SourceSpan, ...]
    reasons: tuple[str, ...]
