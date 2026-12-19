"""Conditional development finding with full record, context and uncertainty."""

from dataclasses import dataclass

from ..interprocedural_multihop import MultiHopCompleteness
from ..neutralization import CodeExecutionContext
from .project_code_violation_record import ProjectCodeViolationRecord


@dataclass(frozen=True, slots=True)
class ProjectCodeFinding:
    finding_id: str
    record: ProjectCodeViolationRecord
    context: CodeExecutionContext
    completeness: MultiHopCompleteness
    assumptions: tuple[str, ...]
    limitations: tuple[str, ...]
