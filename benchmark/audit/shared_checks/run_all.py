"""Evaluate every check; malformed input is an explicit failure."""

import json
from pathlib import Path
from typing import Any, cast

from .check_corpus_v2_is_unadjudicated import check_corpus_v2_is_unadjudicated
from .check_corpus_v2_matches_its_manifest import check_corpus_v2_matches_its_manifest
from .check_engine_is_frozen import check_engine_is_frozen
from .check_harness_drift_is_declared import check_harness_drift_is_declared
from .check_retained_v2_registration_documents import (
    check_retained_v2_registration_documents,
)
from .check_retained_v2_results_are_immutable import (
    check_retained_v2_results_are_immutable,
)
from .check_scored_results_are_immutable import check_scored_results_are_immutable
from .check_surface_topology import check_surface_topology
from .constants import PIN_PATH

CHECKS = (
    ("engine frozen", check_engine_is_frozen),
    ("scored results immutable", check_scored_results_are_immutable),
    ("retained v2 results immutable", check_retained_v2_results_are_immutable),
    ("retained v2 registration documents", check_retained_v2_registration_documents),
    ("corpus v2 unadjudicated", check_corpus_v2_is_unadjudicated),
    ("corpus v2 matches manifest", check_corpus_v2_matches_its_manifest),
    ("surface topology and placement", check_surface_topology),
    ("harness drift declared", check_harness_drift_is_declared),
)


def run_all(root: Path) -> dict[str, list[str]]:
    try:
        parsed: object = json.loads((root / PIN_PATH).read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("pin must be an object")
        pin = cast("dict[str, Any]", parsed)
    except (OSError, ValueError, TypeError) as exc:
        return {"shared pin readable": [f"{type(exc).__name__}: {exc}"]}
    results: dict[str, list[str]] = {}
    for name, check in CHECKS:
        try:
            results[name] = check(root, pin)
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            SyntaxError,
            AttributeError,
        ) as exc:
            results[name] = [f"invalid check input: {type(exc).__name__}: {exc}"]
    return results
