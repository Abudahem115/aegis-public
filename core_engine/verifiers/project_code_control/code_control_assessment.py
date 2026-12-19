"""One exhaustive source/path/domain assessment, not a rule violation."""

from dataclasses import dataclass

from ..project_code_execution.code_execution_flow_assessment import (
    CodeExecutionFlowAssessment,
)
from ..project_code_execution.project_code_path_evaluation import (
    ProjectCodePathEvaluation,
)
from .code_control_status import CodeControlStatus
from .code_control_syntax_witness import CodeControlSyntaxWitness


@dataclass(frozen=True, slots=True)
class CodeControlAssessment:
    source_assessment: CodeExecutionFlowAssessment
    path: ProjectCodePathEvaluation
    status: CodeControlStatus
    domain_kind: str
    excluded_literals: tuple[str, ...]
    # False means not proven (including deliberately unchecked UNKNOWN/UNSAT).
    # It does not prove that the call has a non-default namespace signature.
    default_sink_signature: bool
    witness: CodeControlSyntaxWitness | None
    reason_codes: tuple[str, ...]
