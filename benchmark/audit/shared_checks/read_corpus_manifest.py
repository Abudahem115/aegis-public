"""Read the draft without writing or repairing malformed input."""

import json
from pathlib import Path
from typing import Any, cast

from .constants import CORPUS_V2_MANIFEST_PATH


def read_corpus_manifest(root: Path) -> dict[str, Any]:
    path = root / CORPUS_V2_MANIFEST_PATH
    if path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError("draft manifest exceeds the read bound")
    parsed: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("draft manifest must be an object")
    manifest = cast("dict[str, Any]", parsed)
    if not isinstance(manifest.get("samples"), list):
        raise ValueError("draft manifest must contain a sample list")
    if not manifest["samples"] or any(
        not isinstance(sample, dict)
        for sample in cast("list[object]", manifest["samples"])
    ):
        raise ValueError("draft must contain nonempty sample objects")
    return manifest
