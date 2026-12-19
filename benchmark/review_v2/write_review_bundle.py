"""Materialize a new review packet without overwriting reviews or evidence."""

from pathlib import Path

from .blank_review_rows import blank_review_rows
from .build_review_bundle import build_review_bundle
from .canonical_bytes import canonical_bytes
from .constants import CSV_FIELDS
from .render_review_packet import render_review_packet


def write_review_bundle(root: Path, destination: Path) -> str:
    target = destination.resolve()
    allowed = (root / "outputs").resolve()
    if (
        not allowed.is_relative_to(root.resolve())
        or target == allowed
        or not target.is_relative_to(allowed)
        or target.exists()
    ):
        raise ValueError(
            "choose a new, non-existing directory below repository outputs/"
        )
    packet, key = build_review_bundle(root)
    payloads = {
        "packet.json": canonical_bytes(packet),
        "curator-key.DO-NOT-REVIEW.json": canonical_bytes(key),
        "reviewer-source.md": render_review_packet(packet).encode("utf-8"),
        "reviewer-model.json": canonical_bytes(
            {
                "packet_id": packet["packet_id"],
                "fields": CSV_FIELDS,
                "rows": blank_review_rows(packet),
            }
        ),
    }
    target.mkdir(parents=True, exist_ok=False)
    for name, content in payloads.items():
        with (target / name).open("xb") as stream:
            stream.write(content)
    return str(packet["packet_id"])
