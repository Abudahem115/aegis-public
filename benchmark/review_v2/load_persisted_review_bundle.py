"""Load and authenticate the immutable review packet retained before freezing."""

import hashlib
import json
from pathlib import Path
from typing import Any, cast

from benchmark.audit.shared_checks.constants import CORPUS_V2_ROOT

from .canonical_bytes import canonical_bytes
from .constants import (
    KEY_SCHEMA,
    MANIFEST_SHA256,
    PACKET_SCHEMA,
    PERSISTED_KEY_SHA256,
    PERSISTED_PACKET_SHA256,
)
from .read_bounded_bytes import read_bounded_bytes
from .read_review_source import read_review_source


def load_persisted_review_bundle(
    root: Path, directory: Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the pre-freeze packet/key after checking their bytes and sources."""

    packet_path = directory / "packet.json"
    key_path = directory / "curator-key.DO-NOT-REVIEW.json"
    for target in (packet_path.absolute(), key_path.absolute()):
        if any(
            part.is_symlink() or part.is_junction()
            for part in (target, *target.parents)
        ):
            raise ValueError(
                "persisted v2 review material may not be a filesystem link"
            )
    packet_raw = read_bounded_bytes(packet_path)
    key_raw = read_bounded_bytes(key_path)
    # A recomputed self-hash is not authentication. Bind BOTH artifacts before
    # interpreting fields or opening any source path derived from the key.
    if (
        hashlib.sha256(packet_raw).hexdigest() != PERSISTED_PACKET_SHA256
        or hashlib.sha256(key_raw).hexdigest() != PERSISTED_KEY_SHA256
    ):
        raise ValueError(
            "persisted v2 artifacts differ from the pinned review revision"
        )
    packet = cast("dict[str, Any]", json.loads(packet_raw))
    key = cast("dict[str, Any]", json.loads(key_raw))
    if canonical_bytes(packet) != packet_raw or canonical_bytes(key) != key_raw:
        raise ValueError("persisted v2 review material is not canonical JSON")
    packet_body = dict(packet)
    packet_id = packet_body.pop("packet_id", None)
    if (
        packet.get("schema_version") != PACKET_SCHEMA
        or packet.get("manifest_sha256") != MANIFEST_SHA256
        or packet_id != hashlib.sha256(canonical_bytes(packet_body)).hexdigest()
    ):
        raise ValueError("persisted v2 packet identity is invalid")
    if (
        set(key) != {"schema_version", "packet_id", "manifest_sha256", "entries"}
        or key.get("schema_version") != KEY_SCHEMA
        or key.get("packet_id") != packet_id
        or key.get("manifest_sha256") != MANIFEST_SHA256
        or not isinstance(key.get("entries"), list)
        or len(key["entries"]) != 162
    ):
        raise ValueError("persisted v2 curator key identity is invalid")
    samples = {
        str(item["review_id"]): item
        for item in cast("list[dict[str, str]]", packet.get("samples"))
    }
    if len(samples) != 162:
        raise ValueError("persisted v2 packet must contain 162 unique review ids")
    seen_samples: set[str] = set()
    seen_review_ids: set[str] = set()
    for entry in cast("list[dict[str, str]]", key["entries"]):
        if set(entry) != {"review_id", "sample_id", "source_sha256"}:
            raise ValueError("persisted v2 curator entry is malformed")
        review_id = entry["review_id"]
        sample_id = entry["sample_id"]
        sample = samples.get(review_id)
        if (
            sample is None
            or sample_id in seen_samples
            or review_id in seen_review_ids
            or Path(sample_id).name != sample_id
        ):
            raise ValueError("persisted v2 curator identity is unknown or duplicated")
        source = sample["source"].encode("utf-8")
        actual = read_review_source(root, CORPUS_V2_ROOT / sample_id / "app.py")
        digest = hashlib.sha256(actual).hexdigest()
        if (
            source != actual
            or digest != sample["source_sha256"]
            or digest != entry["source_sha256"]
        ):
            raise ValueError("persisted v2 source identity no longer matches disk")
        seen_samples.add(sample_id)
        seen_review_ids.add(review_id)
    if len(seen_samples) != 162 or seen_review_ids != set(samples):
        raise ValueError("persisted v2 curator key does not cover every source")
    for policy in cast("list[dict[str, Any]]", packet["policy_references"]):
        actual = read_review_source(root, Path(policy["path"]))
        excerpt = "\n".join(
            actual.decode("utf-8").splitlines()[
                policy["first_line"] - 1 : policy["last_line"]
            ]
        )
        if (
            hashlib.sha256(actual).hexdigest() != policy["file_sha256"]
            or excerpt != policy["excerpt"]
        ):
            raise ValueError("persisted v2 policy identity no longer matches disk")
    return packet, key
