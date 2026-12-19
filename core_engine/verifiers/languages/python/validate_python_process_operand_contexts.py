"""Reject altered context joins by replaying the entire source-owned pipeline."""

from ....exceptions import VerifierContractError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...process_execution import ProcessExecutionContext
from ...process_operand_types.module_process_operand_contexts import (
    ModuleProcessOperandContexts,
)
from ...project_code_control.code_control_contract_shape_matches import (
    code_control_contract_shape_matches,
)
from .build_python_process_operand_contexts import build_python_process_operand_contexts


def validate_python_process_operand_contexts(
    value: ModuleProcessOperandContexts,
    snapshot: FileSnapshot,
    module: ProjectModule,
    context: ProcessExecutionContext,
) -> None:
    expected = build_python_process_operand_contexts(snapshot, module, context)
    if not code_control_contract_shape_matches(value, expected) or value != expected:
        raise VerifierContractError(
            "Process operand context evidence disagrees with complete source replay."
        )
