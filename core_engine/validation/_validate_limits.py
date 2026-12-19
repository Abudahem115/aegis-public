"""Validate resource-policy limits."""


def _validate_limits(max_size_bytes: int, max_line_count: int) -> None:
    """Reject booleans and nonsensical resource-policy values."""
    if isinstance(max_size_bytes, bool) or not isinstance(max_size_bytes, int):
        raise TypeError("max_size_bytes must be an integer.")
    if max_size_bytes <= 0:
        raise ValueError("max_size_bytes must be greater than zero.")
    if isinstance(max_line_count, bool) or not isinstance(max_line_count, int):
        raise TypeError("max_line_count must be an integer.")
    if max_line_count < 0:
        raise ValueError("max_line_count must be zero (disabled) or greater.")
