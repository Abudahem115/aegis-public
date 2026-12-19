"""Read a bounded review dependency without following an in-project link."""

from pathlib import Path

from .read_bounded_bytes import read_bounded_bytes


def read_review_source(root: Path, relative: Path) -> bytes:
    """Reject traversal/link dependencies before opening a retained source."""

    if relative.is_absolute() or not relative.parts or any(
        part in {".", ".."} or ":" in part for part in relative.parts
    ):
        raise ValueError("review dependency must be project-relative")
    canonical_root = root.resolve(strict=True)
    target = canonical_root
    for part in relative.parts:
        target = target / part
        if target.is_symlink() or target.is_junction():
            raise ValueError("review dependency may not be a filesystem link")
    if not target.resolve(strict=True).is_relative_to(canonical_root):
        raise ValueError("review dependency escapes the project")
    return read_bounded_bytes(target)
