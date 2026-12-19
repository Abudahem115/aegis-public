"""Canonical SHA-256 identity for one immutable verifier rule registry."""

import json
from hashlib import sha256

from .rule_manifest import RuleManifest


def rule_registry_id(
    registry_schema_version: str,
    manifests: tuple[RuleManifest, ...],
) -> str:
    """Bind the registry identity to every ordered manifest digest."""

    payload = {
        "registry_schema_version": registry_schema_version,
        "manifest_ids": [manifest.manifest_id for manifest in manifests],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
