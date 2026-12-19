"""Bounded preservation checks for explicitly retained, repository-local bytes."""

import hashlib
from pathlib import Path


def check_anchored_file_bytes(
    root: Path,
    anchors: tuple[tuple[str, int, str], ...],
    label: str,
) -> list[str]:
    """Check internal fixed anchors; this does not establish run provenance."""

    problems: list[str] = []
    for relative, expected_size, expected_sha256 in anchors:
        path = root / relative
        try:
            current = root
            components = [current]
            for part in Path(relative).parts:
                current = current / part
                components.append(current)
            if any(item.is_symlink() or item.is_junction() for item in components):
                problems.append(f"{label} uses a linked path: {relative}")
                continue
            if not path.is_file():
                problems.append(f"{label} missing or not a file: {relative}")
                continue
            if path.stat().st_size != expected_size:
                problems.append(f"{label} size changed: {relative}")
                continue
            digest = hashlib.sha256()
            count = 0
            with path.open("rb") as stream:
                # One sentinel byte detects growth without reading unbounded input.
                while count <= expected_size:
                    chunk = stream.read(min(65536, expected_size + 1 - count))
                    if not chunk:
                        break
                    count += len(chunk)
                    digest.update(chunk)
            if count != expected_size or digest.hexdigest() != expected_sha256:
                problems.append(f"{label} bytes changed: {relative}")
        except OSError as exc:
            problems.append(f"{label} unreadable ({type(exc).__name__}): {relative}")
    return problems
