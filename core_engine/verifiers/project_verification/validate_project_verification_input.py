"""Typed public boundary for ProjectVerificationInput."""

from ...exceptions import VerifierContractError
from .project_verification_input import ProjectVerificationInput
from .project_verification_input_contract_error import (
    project_verification_input_contract_error,
)


def validate_project_verification_input(value: ProjectVerificationInput) -> None:
    """Raise a typed error when the project verification input is invalid."""

    error = project_verification_input_contract_error(value)
    if error is not None:
        raise VerifierContractError(
            "Project verification input validation failed.",
            error,
        )
