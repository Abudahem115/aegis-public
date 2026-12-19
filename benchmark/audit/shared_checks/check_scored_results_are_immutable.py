"""Preserved historical result identity check."""

from pathlib import Path
from typing import Any

from ._sha256 import _sha256


def check_scored_results_are_immutable(root: Path, pin: dict[str, Any]) -> list[str]:
    """Scored observations are evidence; they are never edited after the run."""

    problems: list[str] = []
    for relative, expected in sorted(pin["scored_results"].items()):
        path = root / relative
        if not path.exists():
            problems.append(f"scored result deleted: {relative}")
        elif _sha256(path) != expected:
            problems.append(f"scored result modified after its run: {relative}")
    return problems
