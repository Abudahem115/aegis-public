"""Capture the exact set of working-tree-changed project files."""

import os
import re
import subprocess  # nosec B404
from collections.abc import Callable

from .constants import (
    GIT_STATUS_TIMEOUT_SECONDS,
    MAX_CHANGED_PATHS,
    MAX_GIT_ERROR_DETAIL_CHARS,
    MAX_GIT_STATUS_OUTPUT_BYTES,
)
from .git_capture_error import GitCaptureError
from .git_change_set import GitChangeSet
from .parse_git_porcelain_entries import parse_git_porcelain_entries


def capture_git_changes(
    project_root: str,
    git_executable: str = "git",
    process_runner: Callable[
        ..., subprocess.CompletedProcess[bytes]
    ] = subprocess.run,
) -> GitChangeSet:
    """Return exact changed relative paths or fail closed without guessing."""

    try:
        status = process_runner(
            [
                git_executable,
                "-C",
                project_root,
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
            ],
            capture_output=True,
            text=False,
            timeout=GIT_STATUS_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GitCaptureError(
            "Git working-tree status could not be determined.",
            type(error).__name__,
        ) from error
    if status.returncode != 0:
        raise GitCaptureError(
            "The project is not a usable Git working tree.",
            os.fsdecode(status.stderr or status.stdout)[:MAX_GIT_ERROR_DETAIL_CHARS],
        )
    if len(status.stdout) > MAX_GIT_STATUS_OUTPUT_BYTES:
        raise GitCaptureError(
            "Git working-tree status exceeded its capture budget.",
            f"Limit: {MAX_GIT_STATUS_OUTPUT_BYTES} bytes.",
        )
    changed_relative_paths = parse_git_porcelain_entries(status.stdout)
    if len(changed_relative_paths) > MAX_CHANGED_PATHS:
        raise GitCaptureError(
            "Too many changed paths for one bounded capture.",
            f"Count: {len(changed_relative_paths)}; limit: {MAX_CHANGED_PATHS}.",
        )

    try:
        head = process_runner(
            [git_executable, "-C", project_root, "rev-parse", "HEAD"],
            capture_output=True,
            text=False,
            timeout=GIT_STATUS_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        head_commit_sha = None
    else:
        raw_head = head.stdout.strip()
        head_commit_sha = (
            raw_head.decode("ascii")
            if head.returncode == 0
            and re.fullmatch(rb"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", raw_head)
            else None
        )

    return GitChangeSet(
        head_commit_sha=head_commit_sha,
        changed_relative_paths=changed_relative_paths,
    )
