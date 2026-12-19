"""Source replay, not digest syntax, validates the entire type-proof inventory."""

from ....exceptions import VerifierContractError
from ....parsers import ProjectModule
from ....validation import FileSnapshot
from ...process_operand_types import ModuleProcessOperandTypes
from ...project_code_control.code_control_contract_shape_matches import (
    code_control_contract_shape_matches,
)
from .build_python_process_operand_types import build_python_process_operand_types


def validate_python_process_operand_types(
    value: ModuleProcessOperandTypes, snapshot: FileSnapshot, module: ProjectModule
) -> None:
    expected = build_python_process_operand_types(snapshot, module)
    if not code_control_contract_shape_matches(value, expected) or value != expected:
        raise VerifierContractError(
            "Process operand type evidence differs from full source replay."
        )
