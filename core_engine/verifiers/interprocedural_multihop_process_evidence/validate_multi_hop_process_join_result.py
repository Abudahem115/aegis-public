"""Typed public boundary for MultiHopProcessJoinResult."""

from ...exceptions import VerifierContractError
from .multi_hop_process_join_result import MultiHopProcessJoinResult
from .multi_hop_process_join_result_contract_error import (
    multi_hop_process_join_result_contract_error,
)


def validate_multi_hop_process_join_result(result: MultiHopProcessJoinResult) -> None:
    """Raise a typed error when the multi-hop process join result is invalid."""

    error = multi_hop_process_join_result_contract_error(result)
    if error is not None:
        raise VerifierContractError(
            "Multi-hop process join result validation failed.",
            error,
        )
