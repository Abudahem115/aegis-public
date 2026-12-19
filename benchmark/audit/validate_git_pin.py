"""Reject guessed Git identities, including plausible-looking full hashes."""

import hashlib
import re
import shutil

# Read-only Git object inspection, never shell interpretation or checkout.
import subprocess  # nosec B404
from pathlib import Path, PurePosixPath
from typing import Any


def validate_git_pin(
    repository: Path,
    revision: str,
    files: dict[str, dict[str, Any]] | None = None,
) -> None:
    """Require an actual commit object and optionally check its exact blobs."""

    if not isinstance(revision, str) or re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        raise ValueError("Git pin must be a full lowercase SHA-1 commit identity.")
    git = shutil.which("git")
    if git is None:
        raise ValueError("Git is unavailable; commit provenance cannot be verified.")
    # Fixed argument vector, validated hex identity, no shell and no checkout.
    kind = subprocess.run(  # noqa: S603  # nosec B603
        [git, "cat-file", "-t", revision],
        cwd=repository,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if kind.returncode or kind.stdout.strip() != b"commit":
        raise ValueError(f"Git pin does not identify a local commit: {revision}")
    for relative, expected in (files or {}).items():
        path = PurePosixPath(relative)
        if (
            not relative
            or path.is_absolute()
            or ".." in path.parts
            or ":" in relative
            or "\\" in relative
            or path.as_posix() != relative
        ):
            raise ValueError("Pinned file must have a normalized relative path.")
        # Both the hex commit and relative Git object path were validated above.
        blob = subprocess.run(  # noqa: S603  # nosec B603
            [git, "cat-file", "blob", f"{revision}:{relative}"],
            cwd=repository,
            capture_output=True,
            check=False,
            timeout=30,
        )
        if (
            blob.returncode
            or type(expected.get("bytes")) is not int
            or len(blob.stdout) != expected["bytes"]
            or hashlib.sha256(blob.stdout).hexdigest() != expected.get("sha256")
        ):
            raise ValueError(f"Pinned Git file content mismatch: {relative}")
