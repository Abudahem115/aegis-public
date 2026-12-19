"""Read a finding's code line only when it still matches the scanned bytes."""

import hashlib
from pathlib import Path
from typing import Any

from .sanitize_terminal_text import sanitize_terminal_text


def finding_source_line(row: dict[str, Any], project_root: str | None) -> str | None:
    """Return a short terminal-safe sink line, or no line if identity changed."""

    if not project_root:
        return None
    sink = row["sink"]
    expected_hash = sink.get("snapshot_sha256")
    if not isinstance(expected_hash, str):
        return None
    try:
        root = Path(project_root).resolve(strict=True)
        candidate = Path(str(sink["path"]))
        if not candidate.is_absolute():
            candidate = root / candidate
        candidate = candidate.resolve(strict=True)
        candidate.relative_to(root)
        content = candidate.read_bytes()
        if hashlib.sha256(content).hexdigest() != expected_hash:
            return None
        line_number = int(sink["line"])
        if line_number < 1:
            return None
        code_line = content.decode("utf-8", errors="replace").splitlines()[
            line_number - 1
        ].strip()
    except (OSError, ValueError, IndexError, TypeError):
        return None
    safe = sanitize_terminal_text(code_line.expandtabs(4))
    return safe if len(safe) <= 120 else safe[:119] + "…"
