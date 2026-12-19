"""Canonical witness identity derivation from copied Finding values."""

import hashlib
import json


def finding_witness_id(
    witness_schema_version: str,
    candidate_id: str,
    constraint_id: str,
    evaluation_sha256: str,
    formula_sha256: str,
    path_id: str,
    source_sha256: str,
) -> str:
    """Bind one witness identity to its exact evaluation and copied path ID."""

    payload = json.dumps(
        {
            "candidate_id": candidate_id,
            "constraint_id": constraint_id,
            "evaluation_sha256": evaluation_sha256,
            "formula_sha256": formula_sha256,
            "path_id": path_id,
            "schema_version": witness_schema_version,
            "source_sha256": source_sha256,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"witness:{hashlib.sha256(payload).hexdigest()}"
