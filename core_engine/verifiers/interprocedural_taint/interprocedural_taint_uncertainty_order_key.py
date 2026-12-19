"""Canonical selected-binding uncertainty ordering."""

from .interprocedural_taint_uncertainty import InterproceduralTaintUncertainty


def interprocedural_taint_uncertainty_order_key(
    value: InterproceduralTaintUncertainty,
) -> tuple[str, str, str]:
    """Order uncertainty independently of discovery order."""

    return value.binding_id, value.seed_id or "", value.reason
