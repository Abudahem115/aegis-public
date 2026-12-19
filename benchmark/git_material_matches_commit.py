"""Verify that frozen harness files are tracked exactly by one Git commit."""

import re
import shutil
import subprocess  # nosec B404
from pathlib import Path


def git_material_matches_commit(
    repository_root: Path, commit: str, paths: tuple[str, ...]
) -> bool:
    """Return whether every named file exists unchanged at the supplied commit."""

    if re.fullmatch(r"[0-9a-f]{40}", commit) is None:
        return False
    git_executable = shutil.which("git")
    if git_executable is None:
        return False
    try:
        for relative in paths:
            exists = subprocess.run(  # noqa: S603  # nosec B603
                [git_executable, "cat-file", "-e", f"{commit}:{relative}"],
                cwd=repository_root,
                capture_output=True,
                check=False,
                timeout=60,
            )
            if exists.returncode != 0:
                return False
        unchanged = subprocess.run(  # noqa: S603  # nosec B603
            [git_executable, "diff", "--quiet", commit, "--", *paths],
            cwd=repository_root,
            capture_output=True,
            check=False,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return unchanged.returncode == 0
