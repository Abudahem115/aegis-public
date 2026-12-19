"""Deterministic identity for one Python family coverage result."""

import json
from hashlib import sha256

from .family_coverage_gap import FamilyCoverageGap


def python_family_coverage_result_id(
    schema_version: str,
    profile_id: str,
    profile_version: str,
    module_id: str,
    path: str,
    source_sha256: str,
    cwe_ids: tuple[str, ...],
    gaps: tuple[FamilyCoverageGap, ...],
) -> str:
    """Hash profile provenance and every ordered gap identity."""

    payload = {
        "schema_version": schema_version,
        "profile_id": profile_id,
        "profile_version": profile_version,
        "module_id": module_id,
        "path": path,
        "source_sha256": source_sha256,
        "cwe_ids": cwe_ids,
        "gap_ids": tuple(gap.gap_id for gap in gaps),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return f"family-coverage:{sha256(encoded).hexdigest()}"
