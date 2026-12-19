"""Retain both original inventories alongside a narrow type/context join."""

from dataclasses import dataclass

from ..process_execution import ModuleProcessExecution, ProcessExecutionContext
from .module_process_operand_types import ModuleProcessOperandTypes
from .process_operand_context_evidence import ProcessOperandContextEvidence


@dataclass(frozen=True, slots=True)
class ModuleProcessOperandContexts:
    schema_version: str
    result_id: str
    context: ProcessExecutionContext
    operand_types: ModuleProcessOperandTypes
    process_execution: ModuleProcessExecution
    records: tuple[ProcessOperandContextEvidence, ...]
    limitations: tuple[str, ...]
