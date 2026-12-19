"""Public typed validation for an aggregated VerificationResult."""

from ..exceptions import VerifierContractError
from .contracts import VerificationResult, verification_result_contract_error


def validate_verification_result(result: VerificationResult) -> None:
    """Raise a typed error when aggregation or claim boundaries are invalid."""

    error = verification_result_contract_error(result)
    if error is not None:
        raise VerifierContractError("Verification result validation failed.", error)
