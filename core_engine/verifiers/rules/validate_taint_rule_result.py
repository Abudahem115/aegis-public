"""Typed public trust boundary for pre-solver taint rule results."""

from ...exceptions import VerifierContractError
from ..taint import ModuleTaint
from .taint_rule_definition import TaintRuleDefinition
from .taint_rule_result import TaintRuleResult
from .taint_rule_result_contract_error import taint_rule_result_contract_error


def validate_taint_rule_result(
    result: TaintRuleResult,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
) -> None:
    """Raise a typed error when a rule result violates its contract."""

    error = taint_rule_result_contract_error(result, module_taint, rule)
    if error is not None:
        raise VerifierContractError(
            "Taint rule result contract validation failed.",
            error,
        )
