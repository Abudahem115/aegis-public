"""Retain a flushed append-only event before proceeding to the next stage."""

import json
from typing import Any, TextIO


def append_event(handle: TextIO | None, event: dict[str, Any]) -> None:
    """A partially completed run retains its already-produced proposals."""
    if handle is not None:
        handle.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
        handle.flush()
