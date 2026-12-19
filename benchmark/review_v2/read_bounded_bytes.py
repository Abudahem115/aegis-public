"""Read one bounded input snapshot for both parsing and identity."""

from pathlib import Path

from .constants import MAX_INPUT_BYTES


def read_bounded_bytes(path: Path) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("review input exceeds the byte bound")
    return raw
