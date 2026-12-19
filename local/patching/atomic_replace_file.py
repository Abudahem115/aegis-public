"""Perform one same-directory atomic replacement without invoking a shell."""

import os
import secrets
import stat
from contextlib import suppress
from pathlib import Path


def atomic_replace_file(target: Path, content: bytes) -> None:
    """Write, flush, permission-match, and atomically replace one regular file."""

    source_mode = stat.S_IMODE(target.stat(follow_symlinks=False).st_mode)
    temporary = target.with_name(f".{target.name}.aegis-{secrets.token_hex(8)}.tmp")
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
        source_mode,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            descriptor = -1
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, source_mode)
        os.replace(temporary, target)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        with suppress(OSError):
            temporary.unlink(missing_ok=True)
