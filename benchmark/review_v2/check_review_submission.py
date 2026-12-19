"""Bind a submission to regenerated current inputs; check only, never finalize."""

from pathlib import Path
from typing import Any

from .build_review_bundle import build_review_bundle
from .canonical_bytes import canonical_bytes
from .read_bounded_bytes import read_bounded_bytes
from .read_review_csv import read_review_csv
from .render_review_packet import render_review_packet
from .validate_review_rows import validate_review_rows


def check_review_submission(
    root: Path, directory: Path, csv_path: Path
) -> dict[str, Any]:
    packet, key = build_review_bundle(root)
    expected = {
        "packet.json": canonical_bytes(packet),
        "curator-key.DO-NOT-REVIEW.json": canonical_bytes(key),
        "reviewer-source.md": render_review_packet(packet).encode("utf-8"),
    }
    for name, raw in expected.items():
        path = directory / name
        if path.is_symlink() or read_bounded_bytes(path) != raw:
            raise ValueError(f"review bundle identity mismatch: {name}")
    rows, digest = read_review_csv(csv_path)
    result = validate_review_rows(packet, rows)
    result["submission_sha256"] = digest
    return result
