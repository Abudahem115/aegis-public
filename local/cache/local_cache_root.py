"""Resolve the per-user parse-cache root, deliberately outside any project."""

from pathlib import Path


def local_cache_root() -> Path:
    """Return ~/.aegis/cache/parse without performing a filesystem write."""

    return Path.home() / ".aegis" / "cache" / "parse"
