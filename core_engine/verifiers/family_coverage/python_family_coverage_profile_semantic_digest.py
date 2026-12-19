"""Canonical semantic identity for one Python family coverage profile."""

import json
from hashlib import sha256

from .python_family_coverage_profile import PythonFamilyCoverageProfile


def python_family_coverage_profile_semantic_digest(
    value: PythonFamilyCoverageProfile,
) -> str:
    """Hash every declared scope, surface, support class, and limitation."""

    payload = {
        "profile_schema_version": value.profile_schema_version,
        "profile_id": value.profile_id,
        "profile_version": value.profile_version,
        "python_version": value.python_version,
        "platform_profiles": list(value.platform_profiles),
        "cwe_ids": list(value.cwe_ids),
        "surfaces": [
            {
                "cwe_id": surface.cwe_id,
                "target_path": list(surface.target_path),
                "argument_indices": list(surface.argument_indices),
                "support": surface.support.value,
            }
            for surface in value.surfaces
        ],
        "limitations": list(value.limitations),
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return sha256(encoded).hexdigest()
