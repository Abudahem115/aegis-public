"""Atomically replace only the exact sidecar snapshot loaded by this session."""

import os
import tempfile
from pathlib import Path
from typing import Any

from .canonical_bytes import canonical_bytes
from .constants import MAX_INPUT_BYTES
from .read_bounded_bytes import read_bounded_bytes
from .validate_terminal_state import validate_terminal_state


def save_terminal_state(
    packet: dict[str, Any], path: Path, state: dict[str, Any], expected: bytes | None
) -> bytes:
    validate_terminal_state(packet, state)
    raw = canonical_bytes(state)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("terminal review exceeds the byte bound")
    if path.is_symlink() or path.is_junction():
        raise ValueError("terminal state became a filesystem link")
    current = read_bounded_bytes(path) if path.exists() else None
    if current != expected:
        raise ValueError(
            "terminal review changed in another editor; nothing was overwritten"
        )
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=".review-", delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        current = read_bounded_bytes(path) if path.exists() else None
        if path.is_symlink() or current != expected:
            raise ValueError(
                "terminal review changed during save; nothing was overwritten"
            )
        os.replace(temporary, path)
        return raw
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
