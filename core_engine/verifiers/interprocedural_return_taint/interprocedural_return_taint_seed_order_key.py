"""Order key for sorting InterproceduralReturnTaintSeed."""

from .interprocedural_return_taint_seed import InterproceduralReturnTaintSeed


def interprocedural_return_taint_seed_order_key(
    seed: InterproceduralReturnTaintSeed,
) -> tuple[str, str, str, str, str]:
    """Canonical sort key for return taint seeds."""

    return (
        seed.caller_module_id,
        seed.callee_module_id,
        seed.call_edge_id,
        seed.return_site_id,
        seed.seed_id,
    )
