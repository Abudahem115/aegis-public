"""Typed public trust boundary for function taint."""

from ...exceptions import VerifierContractError
from ..data_flow import FunctionDataFlow
from .function_taint import FunctionTaint
from .function_taint_contract_error import function_taint_contract_error
from .taint_policy import TaintPolicy
from .taint_scope_coverage import TaintScopeCoverage


def validate_function_taint(
    result: FunctionTaint,
    data_flow: FunctionDataFlow,
    policy: TaintPolicy,
    scope_coverage: TaintScopeCoverage = (
        TaintScopeCoverage.FUNCTION_LOCAL_VALUES_STATIC_CALL_PATHS
    ),
) -> None:
    """Raise a typed error when function taint violates its contract."""

    error = function_taint_contract_error(
        result,
        data_flow,
        policy,
        scope_coverage,
    )
    if error is not None:
        raise VerifierContractError(
            "Function taint contract validation failed.",
            error,
        )
