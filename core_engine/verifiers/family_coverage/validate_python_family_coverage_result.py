"""Typed validation boundary for Python family coverage results."""

from ...exceptions import VerifierContractError
from .python_family_coverage_result import PythonFamilyCoverageResult
from .python_family_coverage_result_contract_error import (
    python_family_coverage_result_contract_error,
)


def validate_python_family_coverage_result(
    value: PythonFamilyCoverageResult,
) -> None:
    """Raise a verifier contract error for any malformed coverage result."""

    error = python_family_coverage_result_contract_error(value)
    if error is not None:
        raise VerifierContractError("Python family coverage validation failed.", error)
