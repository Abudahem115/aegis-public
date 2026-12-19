"""Verify structural transcription of a retained frozen human-review record.

A passing check does not authorize freezing/exclusions, establish blindness,
or validate the experiment's provenance. It only detects mismatches between
the retained manifest and its review material; it never changes either.
"""

import hashlib
import re
from pathlib import Path
from typing import Any, cast

from .constants import (
    CURATOR_KEY_PATH,
    EXCLUSIONS_PATH,
    REVIEW_MANIFEST_SHA256,
    REVIEW_STATE_PATH,
)
from .index_review_guard_records import index_review_guard_records
from .load_review_guard_json import load_review_guard_json
from .validate_frozen_exclusion import validate_frozen_exclusion
from .validate_frozen_review_row import validate_frozen_review_row


def validate_frozen_review(root: Path, manifest: dict[str, Any]) -> list[str]:
    """Return structural defects without writing or certifying human work."""

    try:
        state, state_bytes = load_review_guard_json(root, REVIEW_STATE_PATH)
        key, _ = load_review_guard_json(root, CURATOR_KEY_PATH)
        exclusions, amendment_bytes = load_review_guard_json(root, EXCLUSIONS_PATH)
        rows = index_review_guard_records(state.get("rows"), "review_id", "review rows")
        entries = index_review_guard_records(
            key.get("entries"), "sample_id", "curator key"
        )
        mapped_reviews = index_review_guard_records(
            key.get("entries"), "review_id", "curator key"
        )
        samples = index_review_guard_records(
            manifest.get("samples"), "sample_id", "manifest"
        )
        excluded = index_review_guard_records(
            exclusions.get("excluded"), "sample_id", "exclusions", allow_empty=True
        )
        index_review_guard_records(
            exclusions.get("excluded"), "review_id", "exclusions", allow_empty=True
        )
    except (OSError, ValueError, TypeError) as error:
        return [f"invalid frozen review metadata: {error}"]

    problems: list[str] = []
    for value, expected, description in (
        (
            state.get("schema_version"),
            "aegis.rq12-v2-terminal-review/1.0.0",
            "state schema",
        ),
        (key.get("schema_version"), "aegis.rq12-v2-review-key/1.0.0", "key schema"),
        (
            exclusions.get("schema_version"),
            "aegis.rq12-v2-exclusions/1.0.0",
            "exclusion schema",
        ),
    ):
        if value != expected:
            problems.append(f"invalid {description}")
    packet_id = state.get("packet_id")
    if (
        not isinstance(packet_id, str)
        or re.fullmatch(r"[0-9a-f]{64}", packet_id) is None
        or key.get("packet_id") != packet_id
    ):
        problems.append("review state and curator key do not name one packet")
    if set(samples) != set(entries) or set(rows) != set(mapped_reviews):
        problems.append(
            "manifest, curator key and review rows differ in exact membership"
        )
    if key.get("manifest_sha256") != REVIEW_MANIFEST_SHA256:
        problems.append(
            "curator key does not name the pinned pre-freeze review revision"
        )
    if not set(excluded).issubset(samples):
        problems.append("exclusion names a sample outside the manifest")

    recorded = hashlib.sha256(state_bytes).hexdigest()
    review_pin = exclusions.get("review_state")
    if not isinstance(review_pin, dict) or review_pin != {
        "path": REVIEW_STATE_PATH.as_posix(),
        "sha256": recorded,
    }:
        problems.append(
            "human review file or its declared path changed since the amendment"
        )
    if manifest.get("review_state_sha256") != recorded:
        problems.append("frozen manifest does not name the current human review state")
    if (
        manifest.get("exclusion_amendment_sha256")
        != hashlib.sha256(amendment_bytes).hexdigest()
    ):
        problems.append("exclusion amendment changed since the retained freeze")
    if (
        manifest.get("frozen") is not True
        or manifest.get("labels_are_proposed_not_adjudicated") is not False
    ):
        problems.append("frozen-review lifecycle flags must be exact booleans")
    # This is the retained pre-execution snapshot, not a live execution flag.
    if manifest.get("aegis_executed_against_corpus") is not False:
        problems.append("retained freeze snapshot must predate sample execution")
    for field, value in (
        ("sample_count", len(samples)),
        ("scored_sample_count", len(samples) - len(excluded)),
        ("excluded_sample_count", len(excluded)),
    ):
        if type(manifest.get(field)) is not int or manifest[field] != value:
            problems.append(f"frozen manifest has incorrect {field}")
    for field, value in (
        ("executed_sample_count", len(samples)),
        ("scored_sample_count", len(samples) - len(excluded)),
        ("excluded_sample_count", len(excluded)),
    ):
        if type(exclusions.get(field)) is not int or exclusions[field] != value:
            problems.append(f"exclusion amendment has incorrect {field}")
    for manifest_field, amendment_field in (
        ("exclusion_amendment", "amendment_id"),
        ("frozen_date", "declared_date"),
    ):
        value = exclusions.get(amendment_field)
        if (
            not isinstance(value, str)
            or not value
            or manifest.get(manifest_field) != value
        ):
            problems.append(f"frozen manifest has incorrect {manifest_field}")

    source_digests: dict[str, str] = {}
    for sample_id, sample in samples.items():
        raw_files = sample.get("files")
        if not isinstance(raw_files, list):
            problems.append(f"{sample_id}: invalid source identity")
            continue
        files = cast("list[object]", raw_files)
        if len(files) != 1 or not isinstance(files[0], dict):
            problems.append(f"{sample_id}: invalid source identity")
            continue
        source_file = cast("dict[str, Any]", files[0])
        if (
            source_file.get("path") != "app.py"
            or not isinstance(source_file.get("sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", source_file["sha256"]) is None
        ):
            problems.append(f"{sample_id}: invalid source identity")
            continue
        source_digests[sample_id] = source_file["sha256"]
    if len(source_digests) != len(samples):
        return problems
    ordered = sorted(
        samples,
        key=lambda sample_id: hashlib.sha256(
            f"rq12-v2-review-order-v1\0{source_digests[sample_id]}\0{sample_id}".encode()
        ).hexdigest(),
    )
    for index, sample_id in enumerate(ordered, 1):
        entry = entries.get(sample_id)
        expected_id = f"R2-{index:04d}"
        row = rows.get(expected_id)
        if entry is None or row is None or entry.get("review_id") != expected_id:
            problems.append(f"{sample_id}: neutral review identity mapping differs")
            continue
        if (
            entry.get("source_sha256") != source_digests[sample_id]
            or row.get("source_sha256") != source_digests[sample_id]
        ):
            problems.append(
                f"{sample_id}: source identity differs across review and manifest"
            )
        if row.get("packet_id") != packet_id:
            problems.append(f"{sample_id}: human row belongs to a different packet")
        problems.extend(
            validate_frozen_review_row(
                samples[sample_id], row, excluded=sample_id in excluded
            )
        )
        if sample_id in excluded:
            problems.extend(
                validate_frozen_exclusion(sample_id, excluded[sample_id], row)
            )
    return problems
