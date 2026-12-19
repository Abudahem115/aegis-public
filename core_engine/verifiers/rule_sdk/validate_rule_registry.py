"""Public exception-raising validation for RuleRegistry."""

from ...exceptions import VerifierContractError
from .rule_registry import RuleRegistry
from .rule_registry_contract_error import rule_registry_contract_error


def validate_rule_registry(registry: RuleRegistry) -> None:
    """Reject malformed, forged, or identity-inconsistent registry state."""

    error = rule_registry_contract_error(registry)
    if error is not None:
        raise VerifierContractError("Invalid verifier rule registry.", error)
