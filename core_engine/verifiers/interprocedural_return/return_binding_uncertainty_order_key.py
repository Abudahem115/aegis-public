"""Canonical ordering key for ReturnBindingUncertainty."""

from .return_binding_uncertainty import ReturnBindingUncertainty


def return_binding_uncertainty_order_key(
    u: ReturnBindingUncertainty,
) -> tuple[str, str, str]:
    """Sort return binding uncertainties deterministically."""

    return (
        u.callee_module_id,
        u.call_edge_id,
        u.reason,
    )
