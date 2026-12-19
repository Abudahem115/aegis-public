"""One source-matched refinement; original security uncertainties survive."""

from dataclasses import dataclass

from ..process_execution import ProcessArgumentsShape, ProcessShellMode
from .process_operand_type_evidence import ProcessOperandTypeEvidence


@dataclass(frozen=True, slots=True)
class ProcessOperandContextEvidence:
    operand: ProcessOperandTypeEvidence
    invocation_id: str | None
    effective_arguments_shape: ProcessArgumentsShape
    shell_mode: ProcessShellMode
    type_refinement_applied: bool
    reasons: tuple[str, ...]
