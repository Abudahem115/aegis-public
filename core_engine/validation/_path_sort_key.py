"""Provide deterministic case-insensitive path ordering."""


def _path_sort_key(path: str) -> tuple[str, str]:
    """Return a stable primary and tie-breaker key for a path."""
    return path.casefold(), path
