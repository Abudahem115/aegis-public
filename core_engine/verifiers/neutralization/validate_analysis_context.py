"""Public exception-raising boundary for analysis contexts."""

from ...exceptions import VerifierContractError
from .analysis_context_contract_error import analysis_context_contract_error
from .candidate_analysis_context import CandidateAnalysisContext


def validate_analysis_context(context: CandidateAnalysisContext) -> None:
    """Reject malformed, forged, or unsupported analysis contexts."""

    error = analysis_context_contract_error(context)
    if error is not None:
        raise VerifierContractError("Invalid candidate analysis context.", error)
