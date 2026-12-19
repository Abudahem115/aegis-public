"""Public exception-raising validation for RuleReference."""

from ...exceptions import VerifierContractError
from .rule_reference import RuleReference
from .rule_reference_contract_error import rule_reference_contract_error


def validate_rule_reference(reference: RuleReference) -> None:
    """Reject malformed or floating rule references before registry lookup."""

    error = rule_reference_contract_error(reference)
    if error is not None:
        raise VerifierContractError("Invalid verifier rule reference.", error)
