"""Contract validation for ReturnBindingUncertainty."""

from .limits import MAX_RETURN_REASON_LENGTH
from .return_binding_uncertainty import ReturnBindingUncertainty


def return_binding_uncertainty_contract_error(
    u: ReturnBindingUncertainty,
) -> str | None:
    """Validate ReturnBindingUncertainty dataclass."""

    if not isinstance(u.call_edge_id, str) or not u.call_edge_id:
        return "ReturnBindingUncertainty call_edge_id must be a non-empty string."
    if not isinstance(u.callee_module_id, str) or not u.callee_module_id:
        return "ReturnBindingUncertainty callee_module_id must be a non-empty string."
    if not isinstance(u.reason, str) or not u.reason:
        return "ReturnBindingUncertainty reason must be a non-empty string."
    if len(u.reason) > MAX_RETURN_REASON_LENGTH:
        return f"ReturnBindingUncertainty reason length exceeds {MAX_RETURN_REASON_LENGTH}."
    return None
