"""Parse one byte-exact -z porcelain v1 Git status stream."""

import os

from .constants import MAX_GIT_ERROR_DETAIL_CHARS
from .git_capture_error import GitCaptureError


def parse_git_porcelain_entries(output: bytes) -> tuple[str, ...]:
    """Return deleted-free changed paths from one -z porcelain v1 stream."""

    tokens = output.split(b"\0")
    changed: list[str] = []
    index = 0
    token_count = len(tokens)
    while index < token_count:
        entry = tokens[index]
        index += 1
        if entry == b"":
            continue
        if len(entry) < 4 or entry[2] != ord(" "):
            raise GitCaptureError(
                "Git working-tree status produced a malformed entry.",
                repr(entry)[:MAX_GIT_ERROR_DETAIL_CHARS],
            )
        index_status, worktree_status = entry[0], entry[1]
        try:
            path = os.fsdecode(entry[3:])
        except UnicodeDecodeError as error:
            raise GitCaptureError(
                "Git returned a path that this host cannot represent safely.",
                repr(entry[3:])[:MAX_GIT_ERROR_DETAIL_CHARS],
            ) from error
        if index_status in (ord("R"), ord("C")) or worktree_status in (
            ord("R"),
            ord("C"),
        ):
            if index >= token_count:
                raise GitCaptureError(
                    "Git working-tree status truncated a rename/copy entry."
                )
            index += 1
        if index_status == ord("D") or worktree_status == ord("D"):
            continue
        changed.append(path)
    return tuple(sorted(set(changed)))
