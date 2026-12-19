"""Deterministic source-order key for symbol bindings."""

from ...ir import SymbolBinding


def symbol_binding_source_order_key(
    binding: SymbolBinding,
) -> tuple[int, int, str, str]:
    """Sort by exact name span, kind, and name."""

    return (
        binding.span.start_byte,
        binding.span.end_byte,
        binding.kind.value,
        binding.name,
    )
