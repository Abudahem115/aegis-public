"""Create a copied zero-width entry or exit span."""

from ....parsers import SourceSpan


def python_zero_width_span(span: SourceSpan, *, at_end: bool) -> SourceSpan:
    """Return a point span without retaining any native syntax object."""

    if at_end:
        return SourceSpan(
            span.end_byte,
            span.end_byte,
            span.end_line,
            span.end_column,
            span.end_line,
            span.end_column,
        )
    return SourceSpan(
        span.start_byte,
        span.start_byte,
        span.start_line,
        span.start_column,
        span.start_line,
        span.start_column,
    )
