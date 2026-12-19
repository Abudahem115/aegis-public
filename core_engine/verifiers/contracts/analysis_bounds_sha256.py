"""Canonical digest for a named immutable analysis-bounds profile."""

import hashlib
import json

from .analysis_bound import AnalysisBound


def analysis_bounds_sha256(
    profile_id: str,
    profile_version: str,
    bounds: tuple[AnalysisBound, ...],
) -> str:
    """Digest ordered named bounds independently from Python object printing."""

    payload = json.dumps(
        {
            "bounds": [[bound.name, bound.value] for bound in bounds],
            "profile_id": profile_id,
            "profile_version": profile_version,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
