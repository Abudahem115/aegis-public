"""Typed public boundary for ProjectVerificationResult."""

from ...exceptions import VerifierContractError
from .project_verification_result import ProjectVerificationResult
from .project_verification_result_contract_error import (
    project_verification_result_contract_error,
)


def validate_project_verification_result(result: ProjectVerificationResult) -> None:
    """Raise a typed error when the project verification result is invalid."""

    error = project_verification_result_contract_error(result)
    if error is not None:
        raise VerifierContractError(
            "Project verification result validation failed.",
            error,
        )
