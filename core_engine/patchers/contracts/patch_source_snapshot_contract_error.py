"""Fail-closed validation for a patcher's immutable source snapshot."""

import hashlib
import re

from ...validation import FileSnapshot


def patch_source_snapshot_contract_error(value: object) -> str | None:
    """Return the first malformed or internally inconsistent snapshot field."""

    if not isinstance(value, FileSnapshot):
        return f"Expected FileSnapshot, got {type(value).__name__}."
    if (
        not isinstance(value.path, str)
        or not value.path
        or "\x00" in value.path
        or not isinstance(value.content, bytes)
        or not isinstance(value.size_bytes, int)
        or isinstance(value.size_bytes, bool)
        or value.size_bytes < 0
        or value.size_bytes != len(value.content)
        or not isinstance(value.non_empty_line_count, int)
        or isinstance(value.non_empty_line_count, bool)
        or value.non_empty_line_count < 0
        or not isinstance(value.sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", value.sha256) is None
    ):
        return "Patch source snapshot fields are malformed."
    if value.sha256 != hashlib.sha256(value.content).hexdigest():
        return "Patch source snapshot digest does not match its immutable bytes."
    expected_non_empty_lines = sum(
        bool(line.strip())
        for line in value.content.decode("utf-8", errors="replace").splitlines()
    )
    if value.non_empty_line_count != expected_non_empty_lines:
        return "Patch source snapshot line count does not match its immutable bytes."
    return None
