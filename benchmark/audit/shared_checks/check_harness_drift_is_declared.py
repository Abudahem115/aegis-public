"""Preserve Claude's declared-harness-drift check without changing its logic."""

import json
from pathlib import Path
from typing import Any

from ._sha256 import _sha256
from .constants import FROZEN_PREREGISTRATION_PATH, HARNESS_DRIFT_PATH


def check_harness_drift_is_declared(root: Path, pin: dict[str, Any]) -> list[str]:
    """Harness code may move after a freeze, but never silently.

    The frozen preregistration hash-links every module that can change a
    reported number. Drifting from it is not automatically wrong -- an
    experiment closes and its code gets refactored -- but undeclared drift
    means a published number can no longer be tied to the code that produced
    it, which is the whole point of hash-linking it.
    """

    del pin  # both sides are read from their own records
    frozen = json.loads((root / FROZEN_PREREGISTRATION_PATH).read_text("utf-8"))[
        "harness_modules"
    ]
    declaration = json.loads((root / HARNESS_DRIFT_PATH).read_text("utf-8"))
    declared = {entry["path"]: entry for entry in declaration["declared"]}

    problems: list[str] = []
    drifted: set[str] = set()
    for relative, record in sorted(frozen.items()):
        path = root / relative
        current = _sha256(path) if path.exists() else None
        if current == record["sha256"]:
            continue
        drifted.add(relative)
        entry = declared.get(relative)
        if entry is None:
            problems.append(
                f"undeclared harness drift: {relative} no longer matches the "
                "frozen preregistration. Declare it in harness-drift.json "
                "with the evidence that its behaviour is unchanged."
            )
        elif entry["current_sha256"] != current:
            problems.append(
                f"stale drift declaration: {relative} has changed again since "
                "it was declared; re-verify behaviour and update the record."
            )
    for relative in sorted(set(declared) - drifted):
        problems.append(
            f"obsolete drift declaration: {relative} now matches the frozen "
            "preregistration again; remove the entry."
        )
    return problems
