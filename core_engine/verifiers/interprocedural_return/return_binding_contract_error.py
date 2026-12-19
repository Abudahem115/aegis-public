from ...parsers import SourceSpan
from ...parsers.source_span_is_within import source_span_is_within
from .return_binding import ReturnBinding
from .return_binding_completeness import ReturnBindingCompleteness
from .return_binding_id import return_binding_id


def return_binding_contract_error(
    binding: ReturnBinding,
) -> str | None:
    """Validate that ReturnBinding obeys contract and digest rules."""

    if not isinstance(binding.binding_id, str) or not binding.binding_id:
        return "ReturnBinding binding_id must be a non-empty string."
    if not isinstance(binding.call_edge_id, str) or not binding.call_edge_id:
        return "ReturnBinding call_edge_id must be a non-empty string."
    if (
        not isinstance(binding.call_graph_digest, str)
        or len(binding.call_graph_digest) != 64
    ):
        return "ReturnBinding call_graph_digest must be a 64-char SHA-256 hex string."

    if not isinstance(binding.callee_module_id, str) or not binding.callee_module_id:
        return "ReturnBinding callee_module_id must be a non-empty string."
    if (
        not isinstance(binding.callee_definition_id, str)
        or not binding.callee_definition_id
    ):
        return "ReturnBinding callee_definition_id must be a non-empty string."
    if (
        not isinstance(binding.callee_source_sha256, str)
        or len(binding.callee_source_sha256) != 64
    ):
        return (
            "ReturnBinding callee_source_sha256 must be a 64-char SHA-256 hex string."
        )
    if not isinstance(binding.return_site_id, str) or not binding.return_site_id:
        return "ReturnBinding return_site_id must be a non-empty string."

    if not isinstance(binding.return_span, SourceSpan):
        return "ReturnBinding return_span must be a SourceSpan."
    if binding.returned_expression_span is not None:
        if not isinstance(binding.returned_expression_span, SourceSpan):
            return (
                "ReturnBinding returned_expression_span must be a SourceSpan or None."
            )
        if not source_span_is_within(
            binding.returned_expression_span, binding.return_span
        ):
            return "ReturnBinding returned_expression_span must be within return_span."

    if not isinstance(binding.caller_module_id, str) or not binding.caller_module_id:
        return "ReturnBinding caller_module_id must be a non-empty string."
    if (
        not isinstance(binding.caller_definition_id, str)
        or not binding.caller_definition_id
    ):
        return "ReturnBinding caller_definition_id must be a non-empty string."
    if (
        not isinstance(binding.caller_source_sha256, str)
        or len(binding.caller_source_sha256) != 64
    ):
        return (
            "ReturnBinding caller_source_sha256 must be a 64-char SHA-256 hex string."
        )
    if not isinstance(binding.call_site_id, str) or not binding.call_site_id:
        return "ReturnBinding call_site_id must be a non-empty string."

    if not isinstance(binding.call_span, SourceSpan):
        return "ReturnBinding call_span must be a SourceSpan."
    if (
        not isinstance(binding.caller_call_value_id, str)
        or not binding.caller_call_value_id
    ):
        return "ReturnBinding caller_call_value_id must be a non-empty string."

    if not isinstance(binding.completeness, ReturnBindingCompleteness):
        return "ReturnBinding completeness must be a ReturnBindingCompleteness member."

    expected_id = return_binding_id(
        binding.call_edge_id,
        binding.call_graph_digest,
        binding.callee_module_id,
        binding.callee_definition_id,
        binding.callee_source_sha256,
        binding.return_site_id,
        binding.return_span,
        binding.returned_expression_span,
        binding.caller_module_id,
        binding.caller_definition_id,
        binding.caller_source_sha256,
        binding.call_site_id,
        binding.call_span,
        binding.caller_call_value_id,
    )
    if binding.binding_id != expected_id:
        return (
            f"ReturnBinding binding_id does not match computed digest: "
            f"expected {expected_id!r}, got {binding.binding_id!r}."
        )
    return None
