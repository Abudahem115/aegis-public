"""Validate directly constructed snapshots at the parser trust boundary."""

import hashlib
import re

from ..validation import FileSnapshot


def file_snapshot_contract_error(snapshot: object) -> str | None:
    """Return the first immutable snapshot contract violation, if any."""

    if not isinstance(snapshot, FileSnapshot):
        return f"Expected FileSnapshot, got {type(snapshot).__name__}."
    if (
        not isinstance(snapshot.path, str)
        or not snapshot.path
        or "\x00" in snapshot.path
    ):
        return "FileSnapshot path must be non-empty NUL-free text."
    if not isinstance(snapshot.content, bytes):
        return "FileSnapshot content must be immutable bytes."
    if (
        isinstance(snapshot.size_bytes, bool)
        or not isinstance(snapshot.size_bytes, int)
        or snapshot.size_bytes < 0
        or snapshot.size_bytes != len(snapshot.content)
    ):
        return "FileSnapshot size must equal the immutable content length."
    if (
        isinstance(snapshot.non_empty_line_count, bool)
        or not isinstance(snapshot.non_empty_line_count, int)
        or snapshot.non_empty_line_count < 0
        or snapshot.non_empty_line_count
        != sum(
            1
            for line in snapshot.content.decode("utf-8", errors="replace").splitlines()
            if line.strip()
        )
    ):
        return "FileSnapshot non-empty line count does not match its content."
    if (
        not isinstance(snapshot.sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", snapshot.sha256) is None
        or snapshot.sha256 != hashlib.sha256(snapshot.content).hexdigest()
    ):
        return "FileSnapshot SHA-256 does not match its immutable content."
    return None
