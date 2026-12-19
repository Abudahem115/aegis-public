"""Build secure platform-aware flags for a read-only file open."""

import os


def _open_flags() -> int:
    """Return the strongest available non-following, non-blocking read flags."""
    flags = os.O_RDONLY
    for flag_name in (
        "O_BINARY",
        "O_CLOEXEC",
        "O_NOINHERIT",
        "O_NONBLOCK",
        "O_NOFOLLOW",
    ):
        flags |= int(getattr(os, flag_name, 0))
    return flags
