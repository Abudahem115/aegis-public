"""Create stable file-local anonymous Python scope identifiers."""


def make_anonymous_scope_id(node_type: str, start_byte: int) -> str:
    """Return a deterministic ID without leaking source text into identity."""

    return f"anonymous:{node_type}:{start_byte}"
