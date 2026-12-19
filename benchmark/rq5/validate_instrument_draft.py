"""Fail before Docker if a draft, fixture, control, or instrument has changed."""

from pathlib import Path
from typing import Any

from benchmark.canonical_json_sha256 import canonical_json_sha256

from .build_instrument_draft import build_instrument_draft


def validate_instrument_draft(repository_root: Path, draft: dict[str, Any]) -> None:
    """Require exact current material, while explicitly keeping scoring disabled."""

    if canonical_json_sha256(draft) != canonical_json_sha256(
        build_instrument_draft(repository_root)
    ):
        raise ValueError(
            "RQ5 draft material or policy changed; regenerate and review before running controls."
        )
