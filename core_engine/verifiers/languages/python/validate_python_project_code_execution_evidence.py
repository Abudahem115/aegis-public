"""Validate exhaustive evidence against actual snapshots, not just its hash."""

from ....exceptions import VerifierContractError
from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...interprocedural_multihop import (
    MultiHopCompleteness,
    MultiHopFlow,
    MultiHopIntrinsicReason,
)
from ...interprocedural_multihop.multi_hop_flow_contract_error import (
    multi_hop_flow_contract_error,
)
from ...neutralization import CodeExecutionContext
from ...project_code_execution.code_execution_evidence_status import (
    CodeExecutionEvidenceStatus,
)
from ...project_code_execution.code_execution_flow_assessment import (
    CodeExecutionFlowAssessment,
)
from ...project_code_execution.project_code_execution_evidence import (
    ProjectCodeExecutionEvidence,
)
from ...project_code_execution.project_code_execution_evidence_id import (
    project_code_execution_evidence_id,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...taint import TaintPolicy
from .build_python_project_code_execution_evidence import (
    build_python_project_code_execution_evidence,
)


def validate_python_project_code_execution_evidence(
    evidence: ProjectCodeExecutionEvidence,
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    requested_policies: tuple[TaintPolicy, ...],
) -> None:
    """Reject omissions/upgrades/context changes even after honest rehashing."""

    if not isinstance(evidence, ProjectCodeExecutionEvidence):
        raise VerifierContractError("Expected ProjectCodeExecutionEvidence.")
    if (
        not isinstance(evidence.completeness, MultiHopCompleteness)
        or not isinstance(evidence.intrinsic_uncertainty_reasons, tuple)
        or any(
            not isinstance(reason, MultiHopIntrinsicReason)
            for reason in evidence.intrinsic_uncertainty_reasons
        )
        or not isinstance(evidence.context, CodeExecutionContext)
        or evidence.context.language_id is not LanguageId.PYTHON
        or not isinstance(evidence.assessments, tuple)
        or any(
            not isinstance(item, CodeExecutionFlowAssessment)
            or not isinstance(item.status, CodeExecutionEvidenceStatus)
            or not isinstance(item.flow, MultiHopFlow)
            or multi_hop_flow_contract_error(item.flow) is not None
            for item in evidence.assessments
        )
    ):
        raise VerifierContractError(
            "Code-execution evidence has invalid contract types."
        )
    expected = build_python_project_code_execution_evidence(
        modules, tracking, requested_policies
    )
    if (
        evidence != expected
        or evidence.evidence_id != project_code_execution_evidence_id(evidence)
    ):
        raise VerifierContractError(
            "Code-execution evidence disagrees with its owned inputs."
        )
