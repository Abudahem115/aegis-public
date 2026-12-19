"""Compare mutation-sensitive descriptor metadata."""

import os


def _same_file_metadata(left: os.stat_result, right: os.stat_result) -> bool:
    """Require size, modification time, and change time to remain stable."""

    return (
        left.st_size,
        left.st_mtime_ns,
        left.st_ctime_ns,
    ) == (
        right.st_size,
        right.st_mtime_ns,
        right.st_ctime_ns,
    )
