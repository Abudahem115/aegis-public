"""Normalize the optional file-extension allowlist."""


def _normalize_extensions(
    allowed_extensions: tuple[str, ...] | None,
) -> tuple[str, ...] | None:
    """Validate and case-fold a tuple of allowed file extensions."""
    if allowed_extensions is None:
        return None
    if not isinstance(allowed_extensions, tuple):
        raise TypeError("allowed_extensions must be None or a tuple of strings.")
    if not allowed_extensions:
        raise ValueError(
            "allowed_extensions must not be empty; pass None to accept all files."
        )
    if any(not isinstance(item, str) for item in allowed_extensions):
        raise TypeError("Every allowed extension must be a string.")
    if any(not item or "\x00" in item for item in allowed_extensions):
        raise ValueError("allowed_extensions cannot contain empty or NUL values.")
    normalized = tuple(item.casefold() for item in allowed_extensions)
    if len(set(normalized)) != len(normalized):
        raise ValueError("allowed_extensions cannot contain duplicate suffixes.")
    return normalized
