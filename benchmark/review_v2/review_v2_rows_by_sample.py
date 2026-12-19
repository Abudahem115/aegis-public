"""Resolve source-bound v2 review rows to their hidden sample identities."""

from typing import Any, cast

from .constants import KEY_SCHEMA, MANIFEST_SHA256


def review_v2_rows_by_sample(
    packet: dict[str, Any],
    key: dict[str, Any],
    state: dict[str, Any],
) -> dict[str, dict[str, str]]:
    """Return copied rows keyed by sample id after validating the identity chain."""

    if set(key) != {
        "schema_version",
        "packet_id",
        "manifest_sha256",
        "entries",
    }:
        raise ValueError("invalid v2 curator key structure")
    if (
        key.get("schema_version") != KEY_SCHEMA
        or key.get("packet_id") != packet.get("packet_id")
        or key.get("manifest_sha256") != packet.get("manifest_sha256")
        or key.get("manifest_sha256") != MANIFEST_SHA256
    ):
        raise ValueError("v2 curator key belongs to different review inputs")

    raw_entries_value: object = key.get("entries")
    if not isinstance(raw_entries_value, list):
        raise ValueError("v2 curator key must contain exactly 162 entries")
    raw_entries = cast("list[object]", raw_entries_value)
    if len(raw_entries) != 162:
        raise ValueError("v2 curator key must contain exactly 162 entries")
    packet_samples = {
        str(sample["review_id"]): sample
        for sample in cast("list[dict[str, str]]", packet["samples"])
    }
    state_rows = {
        str(row["review_id"]): row
        for row in cast("list[dict[str, str]]", state["rows"])
    }
    if len(packet_samples) != 162 or len(state_rows) != 162:
        raise ValueError("v2 packet or state contains duplicate review ids")

    rows_by_sample: dict[str, dict[str, str]] = {}
    seen_review_ids: set[str] = set()
    for raw_entry in raw_entries:
        if not isinstance(raw_entry, dict):
            raise ValueError("invalid v2 curator key entry")
        entry_object = cast("dict[object, object]", raw_entry)
        if set(entry_object) != {
            "review_id",
            "sample_id",
            "source_sha256",
        } or any(
            not isinstance(item_key, str) or not isinstance(value, str)
            for item_key, value in entry_object.items()
        ):
            raise ValueError("invalid v2 curator key entry")
        entry = cast("dict[str, str]", entry_object)
        review_id = entry["review_id"]
        sample_id = entry["sample_id"]
        if (
            not review_id
            or not sample_id
            or review_id in seen_review_ids
            or sample_id in rows_by_sample
            or review_id not in packet_samples
            or review_id not in state_rows
        ):
            raise ValueError("v2 curator key contains unknown or duplicate identity")
        seen_review_ids.add(review_id)
        packet_sample = packet_samples[review_id]
        row = state_rows[review_id]
        if (
            entry["source_sha256"] != packet_sample["source_sha256"]
            or entry["source_sha256"] != row["source_sha256"]
        ):
            raise ValueError("v2 source identity differs across packet, key and state")
        rows_by_sample[sample_id] = dict(row)
    if seen_review_ids != set(packet_samples) or len(rows_by_sample) != 162:
        raise ValueError("v2 curator key does not cover the complete review packet")
    return dict(sorted(rows_by_sample.items()))
