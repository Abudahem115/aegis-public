"""Serialize one dotted sink/source target path within its budget.

Reported as an object rather than a bare list so a clipped path is never
mistaken for a shorter, different target: "os.system" and a truncated
"os.system.something.deeper" must not read identically to a scorer.
"""

from typing import Any

from .constants import MAX_EVIDENCE_TARGET_PATH_PARTS


def target_path_evidence(target_path: tuple[str, ...]) -> dict[str, Any]:
    """Return the bounded parts plus the original length and a clip flag."""

    parts = target_path[:MAX_EVIDENCE_TARGET_PATH_PARTS]
    return {
        "parts": list(parts),
        "part_count": len(target_path),
        "truncated": len(target_path) > len(parts),
    }
