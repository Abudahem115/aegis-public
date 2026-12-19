"""Contract validation for InterproceduralReturnTaintUncertainty."""

from .interprocedural_return_taint_uncertainty import (
    InterproceduralReturnTaintUncertainty,
)
from .limits import MAX_RETURN_TAINT_REASON_LENGTH


def interprocedural_return_taint_uncertainty_contract_error(
    u: InterproceduralReturnTaintUncertainty,
) -> str | None:
    """Validate InterproceduralReturnTaintUncertainty dataclass."""

    if u.seed_id is not None and not isinstance(u.seed_id, str):
        return "InterproceduralReturnTaintUncertainty seed_id must be a string or None."
    if not isinstance(u.caller_module_id, str) or not u.caller_module_id:
        return "InterproceduralReturnTaintUncertainty caller_module_id must be a non-empty string."
    if not isinstance(u.reason, str) or not u.reason:
        return (
            "InterproceduralReturnTaintUncertainty reason must be a non-empty string."
        )
    if len(u.reason) > MAX_RETURN_TAINT_REASON_LENGTH:
        return f"InterproceduralReturnTaintUncertainty reason length exceeds {MAX_RETURN_TAINT_REASON_LENGTH}."
    return None
