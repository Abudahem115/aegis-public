"""Deterministic directory-entry ordering."""

import os


def _directory_entry_sort_key(entry: os.DirEntry[str]) -> tuple[str, str]:
    """Sort names case-insensitively with a stable exact-name tie-breaker."""

    return (entry.name.casefold(), entry.name)
