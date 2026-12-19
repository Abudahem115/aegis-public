"""Typed validation boundary for project process-execution evidence."""

from ...exceptions import VerifierContractError
from ..process_execution import ProcessExecutionContext
from ..project_tracking import ProjectTaintTrackingResult
from ..taint import TaintPolicy
from .project_process_execution_evidence import ProjectProcessExecutionEvidence
from .project_process_execution_evidence_contract_error import (
    project_process_execution_evidence_contract_error,
)


def validate_project_process_execution_evidence(
    value: ProjectProcessExecutionEvidence,
    expected_tracking_result: ProjectTaintTrackingResult,
    expected_context: ProcessExecutionContext,
    expected_policy: TaintPolicy,
) -> None:
    """Raise a typed error when exact retained evidence is inconsistent."""

    error = project_process_execution_evidence_contract_error(
        value,
        expected_tracking_result,
        expected_context,
        expected_policy,
    )
    if error is not None:
        raise VerifierContractError(
            "Project process-execution evidence validation failed.", error
        )
