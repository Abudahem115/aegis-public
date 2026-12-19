"""Typed public trust boundary for pre-solver taint rules."""

from ...exceptions import VerifierContractError
from .taint_rule_definition import TaintRuleDefinition
from .taint_rule_definition_contract_error import (
    taint_rule_definition_contract_error,
)


def validate_taint_rule_definition(rule: TaintRuleDefinition) -> None:
    """Raise a typed error when a taint rule violates its contract."""

    error = taint_rule_definition_contract_error(rule)
    if error is not None:
        raise VerifierContractError("Taint rule validation failed.", error)
