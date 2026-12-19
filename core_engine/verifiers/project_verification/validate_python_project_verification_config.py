"""Typed public boundary for PythonProjectVerificationConfig."""

from ...exceptions import VerifierContractError
from .python_project_verification_config import PythonProjectVerificationConfig
from .python_project_verification_config_contract_error import (
    python_project_verification_config_contract_error,
)


def validate_python_project_verification_config(
    config: PythonProjectVerificationConfig,
) -> None:
    """Raise a typed error when the project verification config is invalid."""

    error = python_project_verification_config_contract_error(config)
    if error is not None:
        raise VerifierContractError(
            "Python project verification config validation failed.",
            error,
        )
