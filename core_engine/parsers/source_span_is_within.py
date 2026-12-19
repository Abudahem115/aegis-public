"""Validate byte and point ordering for one source span."""

from .foundation import SourceSpan


def source_span_is_within(span: object, container: SourceSpan) -> bool:
    """Return whether a well-formed span is contained by another span."""

    if not isinstance(span, SourceSpan) or not isinstance(container, SourceSpan):
        return False
    values = (
        span.start_byte,
        span.end_byte,
        span.start_line,
        span.start_column,
        span.end_line,
        span.end_column,
        container.start_byte,
        container.end_byte,
        container.start_line,
        container.start_column,
        container.end_line,
        container.end_column,
    )
    if any(isinstance(value, bool) or not isinstance(value, int) for value in values):
        return False
    if any(value < 0 for value in values):
        return False
    if span.start_byte > span.end_byte or container.start_byte > container.end_byte:
        return False
    if (span.start_line, span.start_column) > (span.end_line, span.end_column):
        return False
    if (container.start_line, container.start_column) > (
        container.end_line,
        container.end_column,
    ):
        return False
    return (
        container.start_byte <= span.start_byte <= span.end_byte <= container.end_byte
        and (container.start_line, container.start_column)
        <= (span.start_line, span.start_column)
        <= (span.end_line, span.end_column)
        <= (container.end_line, container.end_column)
    )
