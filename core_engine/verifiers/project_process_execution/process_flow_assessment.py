"""One immutable cross-file flow-to-process-context assessment."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from ..interprocedural_multihop import MultiHopFlow
from ..process_execution import ProcessControlKind, ProcessInvocationEvaluation
from .process_flow_status import ProcessFlowStatus


@dataclass(frozen=True, slots=True)
class ProcessFlowAssessment:
    """Retain the original flow even when process correlation is unknown."""

    assessment_id: str
    flow: MultiHopFlow
    source_module_sha256: str
    sink_module_sha256: str
    process_invocation: ProcessInvocationEvaluation | None
    operand_span: SourceSpan | None
    argv_index: int | None
    control_kind: ProcessControlKind
    status: ProcessFlowStatus
    reason_codes: tuple[str, ...]
