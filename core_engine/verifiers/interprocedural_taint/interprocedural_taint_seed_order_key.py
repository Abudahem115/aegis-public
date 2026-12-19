"""Canonical parameter-seed ordering."""

from .interprocedural_taint_seed import InterproceduralTaintSeed


def interprocedural_taint_seed_order_key(
    value: InterproceduralTaintSeed,
) -> tuple[str, str, str, str]:
    """Order seeds by boundary, upstream flow, parameter, and identity."""

    return (
        value.binding_id,
        value.upstream_taint_flow_id,
        value.parameter_definition_id,
        value.seed_id,
    )
