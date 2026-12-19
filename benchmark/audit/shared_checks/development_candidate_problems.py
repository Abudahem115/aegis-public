"""Validate the declaration that lets an engine increment be committed.

Returning None means a well-formed, current declaration covers the divergence.
Anything else is the list of reasons it does not, and the caller reports those
alongside the moved-hash message so the operator sees both what moved and why
the declaration did not cover it.
"""

import json
from pathlib import Path
from typing import Any, cast

DEVELOPMENT_CANDIDATE_PATH = Path("docs/benchmarks/development-candidate.json")

_REQUIRED_TEXT_FIELDS = ("candidate_id", "declared_by", "authorised_by", "purpose")
_PINNED_FIELDS = ("engine_commit", "engine_content_sha256", "engine_file_count")


def development_candidate_problems(
    root: Path,
    expected: dict[str, Any],
) -> list[str] | None:
    """Return None when a valid declaration covers the engine divergence."""

    path = root / DEVELOPMENT_CANDIDATE_PATH
    if not path.is_file():
        return [
            "no development candidate is declared; an engine increment must "
            f"declare itself in {DEVELOPMENT_CANDIDATE_PATH.as_posix()}"
        ]
    try:
        declaration = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return [f"the development candidate declaration is unreadable: {error}"]
    if not isinstance(declaration, dict):
        return ["the development candidate declaration must be an object"]
    fields: dict[str, Any] = cast("dict[str, Any]", declaration)
    problems: list[str] = []
    for field in _REQUIRED_TEXT_FIELDS:
        value = fields.get(field)
        if not isinstance(value, str) or not value.strip():
            problems.append(
                f"the development candidate declaration is missing {field}"
            )
    if fields.get("scored_runs_permitted") is not False:
        problems.append(
            "the development candidate declaration must record "
            "scored_runs_permitted: false"
        )
    declared_pin = fields.get("diverges_from")
    if not isinstance(declared_pin, dict):
        problems.append(
            "the development candidate declaration must name the pin it "
            "diverges from"
        )
        return problems
    diverges: dict[str, Any] = cast("dict[str, Any]", declared_pin)
    for field in _PINNED_FIELDS:
        if diverges.get(field) != expected.get(field.removeprefix("engine_")):
            problems.append(
                "the development candidate declares a different frozen "
                f"candidate than the pin records ({field}); it was written "
                "against another pin and must be renewed"
            )
    return problems or None
