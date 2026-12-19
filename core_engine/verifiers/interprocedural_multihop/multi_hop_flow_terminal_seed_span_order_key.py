"""Explicit source-span ordering for terminal-seed spans."""

from ...parsers import SourceSpan


def multi_hop_flow_terminal_seed_span_order_key(
    span: SourceSpan,
) -> tuple[int, int, int, int, int, int]:
    """Order byte and point coordinates without implicit dataclass ordering."""

    return (
        span.start_byte,
        span.end_byte,
        span.start_line,
        span.start_column,
        span.end_line,
        span.end_column,
    )
