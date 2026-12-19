"""Stable identity derivation for a copied Python Boolean predicate."""

import hashlib
import json


def python_path_predicate_id(
    function_definition_id: str,
    semantic_key: str,
    definition_ids: tuple[str, ...],
) -> str:
    """Hash semantic form and exact reaching-definition identity."""

    payload = json.dumps(
        {
            "definition_ids": list(definition_ids),
            "function_definition_id": function_definition_id,
            "semantic_key": semantic_key,
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"pybool:{hashlib.sha256(payload).hexdigest()}"
