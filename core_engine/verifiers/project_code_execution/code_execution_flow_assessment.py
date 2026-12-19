"""Source-bound assessment retaining the entire original multi-hop flow."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from ..interprocedural_multihop import MultiHopFlow
from .code_execution_evidence_status import CodeExecutionEvidenceStatus


@dataclass(frozen=True, slots=True)
class CodeExecutionFlowAssessment:
    """Do not interpret IDENTITY_BOUND or an empty reason set as SAT or SAFE."""

    flow: MultiHopFlow
    source_sha256: str
    sink_sha256: str
    sink_argument_span: SourceSpan | None
    status: CodeExecutionEvidenceStatus
    reason_codes: tuple[str, ...]
