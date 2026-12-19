"""Canonical ordering key for ReturnBinding."""

from .return_binding import ReturnBinding


def return_binding_order_key(
    binding: ReturnBinding,
) -> tuple[str, str, int, int, str, str, int, int]:
    """Sort return bindings deterministically by caller and callee coordinates."""

    return (
        binding.caller_module_id,
        binding.caller_definition_id,
        binding.call_span.start_byte,
        binding.call_span.end_byte,
        binding.callee_module_id,
        binding.callee_definition_id,
        binding.return_span.start_byte,
        binding.return_span.end_byte,
    )
