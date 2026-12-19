"""Canonical module provenance ordering."""

from .interprocedural_module_provenance import InterproceduralModuleProvenance


def interprocedural_module_provenance_order_key(
    value: InterproceduralModuleProvenance,
) -> tuple[str, str, str]:
    """Order modules independently of caller input ordering."""

    return value.module_id, value.path, value.source_sha256
