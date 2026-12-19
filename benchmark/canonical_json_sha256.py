"""Hash a projection with the exact canonical form the protocol names."""

import hashlib
import json
from typing import Any


def canonical_json_sha256(payload: dict[str, Any]) -> str:
    """Return sha256 over canonical JSON: sorted keys, compact, UTF-8."""

    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
