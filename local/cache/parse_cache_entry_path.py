"""Deterministic on-disk location for one content-addressed cache entry."""

from pathlib import Path


def parse_cache_entry_path(
    cache_root: Path,
    parser_identity_digest: str,
    source_sha256: str,
) -> Path:
    """Return a path keyed only by content and parser identity, never a path."""

    return (
        cache_root
        / parser_identity_digest[:2]
        / parser_identity_digest
        / source_sha256[:2]
        / f"{source_sha256}.json"
    )
