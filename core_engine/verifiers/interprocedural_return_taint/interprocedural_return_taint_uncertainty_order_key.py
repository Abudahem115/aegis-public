"""Order key for sorting InterproceduralReturnTaintUncertainty."""

from .interprocedural_return_taint_uncertainty import (
    InterproceduralReturnTaintUncertainty,
)


def interprocedural_return_taint_uncertainty_order_key(
    u: InterproceduralReturnTaintUncertainty,
) -> tuple[str, str, str]:
    """Canonical sort key for return taint uncertainties."""

    return (
        u.caller_module_id,
        u.seed_id or "",
        u.reason,
    )
