"""Read bounded review metadata once, without repairing or writing it."""

import json
from pathlib import Path
from typing import Any, cast

from .unique_review_json_object import unique_review_json_object


def load_review_guard_json(root: Path, relative: Path) -> tuple[dict[str, Any], bytes]:
    """Return the object and exact bytes used for identity comparisons."""

    path = root / relative
    for candidate in (path, *path.parents):
        if candidate == root:
            break
        if candidate.is_symlink() or candidate.is_junction():
            raise ValueError(f"linked review metadata is not accepted: {relative}")
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"review metadata escapes repository: {relative}")
    if path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError(f"review metadata exceeds the read bound: {relative}")
    with path.open("rb") as stream:
        raw = stream.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError(f"review metadata exceeds the read bound: {relative}")
    parsed: object = json.loads(raw, object_pairs_hook=unique_review_json_object)
    if not isinstance(parsed, dict):
        raise ValueError(f"review metadata must be an object: {relative}")
    return cast("dict[str, Any]", parsed), raw
