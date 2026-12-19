"""Contract error checker for ComprehensionBinding."""

from ...parsers import SourceSpan
from .comprehension_binding import ComprehensionBinding


def comprehension_binding_contract_error(
    binding: ComprehensionBinding,
) -> str | None:
    """Validate that ComprehensionBinding obeys contract invariants."""

    if not isinstance(binding.target_name, str) or not binding.target_name:
        return "ComprehensionBinding.target_name must be a non-empty string."
    if not isinstance(binding.target_span, SourceSpan):
        return "ComprehensionBinding.target_span must be a SourceSpan."
    if binding.target_span.start_byte > binding.target_span.end_byte:
        return "ComprehensionBinding.target_span start_byte cannot exceed end_byte."
    return None
