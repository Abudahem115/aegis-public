"""Read one resumable JSON snapshot, without creating a file on quit/status."""

import json
from pathlib import Path
from typing import Any

from .blank_review_rows import blank_review_rows
from .canonical_bytes import canonical_bytes
from .constants import TERMINAL_SCHEMA
from .read_bounded_bytes import read_bounded_bytes
from .validate_terminal_state import validate_terminal_state


def load_terminal_state(
    packet: dict[str, Any], path: Path
) -> tuple[dict[str, Any], bytes | None]:
    if path.is_symlink() or path.is_junction():
        raise ValueError("terminal review may not be a filesystem link")
    raw = read_bounded_bytes(path) if path.exists() else None
    state = (
        json.loads(raw)
        if raw is not None
        else {
            "schema_version": TERMINAL_SCHEMA,
            "packet_id": packet["packet_id"],
            "rows": blank_review_rows(packet),
        }
    )
    if raw is not None and canonical_bytes(state) != raw:
        raise ValueError(
            "state is not the canonical saved JSON; preserve it for investigation"
        )
    validate_terminal_state(packet, state)
    return state, raw
