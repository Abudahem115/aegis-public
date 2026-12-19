"""Deterministic sort key for ComprehensionBinding."""

from .comprehension_binding import ComprehensionBinding


def comprehension_binding_order_key(
    binding: ComprehensionBinding,
) -> tuple[int, int, str]:
    """Sort key based on target span start byte, end byte, and target name."""

    return (
        binding.target_span.start_byte,
        binding.target_span.end_byte,
        binding.target_name,
    )
