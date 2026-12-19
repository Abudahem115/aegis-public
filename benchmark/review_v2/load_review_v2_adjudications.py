"""Load complete v2 human decisions through the source-bound review chain."""

from pathlib import Path
from typing import Any

from .adjudications_from_review_v2 import adjudications_from_review_v2
from .load_persisted_review_bundle import load_persisted_review_bundle
from .load_terminal_state import load_terminal_state
from .terminal_state_path import terminal_state_path


def load_review_v2_adjudications(
    root: Path, state_path: Path
) -> dict[str, dict[str, Any]]:
    """Return validated sample-keyed decisions without writing any artifact."""

    target = terminal_state_path(root, state_path)
    packet, key = load_persisted_review_bundle(root, target.parent)
    state, _ = load_terminal_state(packet, target)
    return adjudications_from_review_v2(packet, key, state)
