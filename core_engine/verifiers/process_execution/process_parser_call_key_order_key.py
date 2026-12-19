"""Deterministic ordering for selected parser call keys."""

from ...parsers import SourceSpan


def process_parser_call_key_order_key(
    value: tuple[str, SourceSpan, tuple[str, ...]],
) -> tuple[int, int, str, str]:
    """Order parser-call coverage by source position and identity."""

    definition_id, span, target_path = value
    return (
        span.start_byte,
        span.end_byte,
        ".".join(target_path),
        definition_id,
    )
