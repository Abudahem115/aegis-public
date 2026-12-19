"""Typed validation boundary for Python family coverage profiles."""

from ...exceptions import VerifierContractError
from .python_family_coverage_profile import PythonFamilyCoverageProfile
from .python_family_coverage_profile_contract_error import (
    python_family_coverage_profile_contract_error,
)


def validate_python_family_coverage_profile(
    value: PythonFamilyCoverageProfile,
) -> None:
    """Raise a verifier contract error for a malformed coverage profile."""

    error = python_family_coverage_profile_contract_error(value)
    if error is not None:
        raise VerifierContractError("Python family coverage profile failed.", error)
