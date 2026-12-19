"""Typed public trust boundary for taint policies."""

from ...exceptions import VerifierContractError
from .taint_policy import TaintPolicy
from .taint_policy_contract_error import taint_policy_contract_error


def validate_taint_policy(policy: TaintPolicy) -> None:
    """Raise a typed error when a taint policy violates its contract."""

    error = taint_policy_contract_error(policy)
    if error is not None:
        raise VerifierContractError("Taint policy validation failed.", error)
