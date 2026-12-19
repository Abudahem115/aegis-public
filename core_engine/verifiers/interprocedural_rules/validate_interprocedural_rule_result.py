"""Typed public boundary for InterproceduralRuleResult."""

from ...exceptions import VerifierContractError
from ..interprocedural_multihop_process_evidence import MultiHopProcessJoinResult
from ..rules import TaintRuleDefinition
from .interprocedural_rule_result import InterproceduralRuleResult
from .interprocedural_rule_result_contract_error import (
    interprocedural_rule_result_contract_error,
)


def validate_interprocedural_rule_result(
    result: InterproceduralRuleResult,
    join_result: MultiHopProcessJoinResult,
    rule: TaintRuleDefinition,
) -> None:
    """Raise a typed error when the interprocedural rule result is invalid."""

    error = interprocedural_rule_result_contract_error(result, join_result, rule)
    if error is not None:
        raise VerifierContractError(
            "Interprocedural rule result validation failed.",
            error,
        )
