"""Normalize the project-discovery directory exclusions."""

import os
from collections.abc import Collection

from .constants import EXCLUDED_DIRS


def _normalize_excluded_dirs(excluded_dirs: Collection[str] | None) -> frozenset[str]:
    """Validate and case-fold directory basenames excluded from traversal."""
    if excluded_dirs is None:
        return frozenset(name.casefold() for name in EXCLUDED_DIRS)
    if isinstance(excluded_dirs, (str, bytes)):
        raise TypeError(
            "excluded_dirs must be a collection of directory names, not a string."
        )
    names = list(excluded_dirs)
    if any(not isinstance(name, str) for name in names):
        raise TypeError("Every excluded directory name must be a string.")
    if any(
        not name
        or "\x00" in name
        or name in {".", ".."}
        or os.path.basename(name) != name
        for name in names
    ):
        raise ValueError("excluded_dirs entries must be non-empty basenames.")
    return frozenset(name.casefold() for name in names)
