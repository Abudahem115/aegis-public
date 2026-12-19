"""Refuse a smoke fixture that overlaps either benchmark manifest.

Requirement 6. Checked by identifier AND by content digest, because renaming
a benchmark sample would defeat an id-only check while still running scored
material through a non-scored path.
"""

import hashlib
import json
from pathlib import Path
from typing import Any, cast

MANIFEST_PATHS: tuple[str, ...] = (
    "docs/benchmarks/rq12-adversarial-manifest.json",
    "docs/benchmarks/rq3-owasp-out-of-scope-manifest.json",
)


class SmokeFixtureCollisionError(Exception):
    """Raised when a smoke fixture is really benchmark material."""


def assert_fixture_is_not_benchmark_material(
    sample_id: str, fixture_root: Path, *, repository_root: Path
) -> None:
    """Raise if the id or any source digest appears in a benchmark manifest."""

    known_ids: set[str] = set()
    known_digests: set[str] = set()
    for relative in MANIFEST_PATHS:
        path = repository_root / relative
        if not path.exists():
            continue
        manifest = cast(
            "dict[str, Any]", json.loads(path.read_text(encoding="utf-8"))
        )
        for sample in _samples(manifest):
            known_ids.add(str(sample.get("sample_id")))
            known_digests.add(str(sample.get("source_sha256")))
            for entry in _files(sample):
                known_digests.add(str(entry.get("sha256")))

    problems: list[str] = []
    if sample_id in known_ids:
        problems.append(f"sample_id {sample_id} is a benchmark sample")
    for source in sorted(fixture_root.rglob("*.py")):
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        if digest in known_digests:
            problems.append(
                f"{source.name} has the same content as a benchmark sample"
            )
    if problems:
        raise SmokeFixtureCollisionError(
            "This fixture is benchmark material and must not run outside the "
            "scored path: " + "; ".join(problems)
        )


def _samples(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    values = cast("list[Any]", manifest.get("samples") or [])
    return [cast("dict[str, Any]", v) for v in values if isinstance(v, dict)]


def _files(sample: dict[str, Any]) -> list[dict[str, Any]]:
    values = cast("list[Any]", sample.get("files") or [])
    return [cast("dict[str, Any]", v) for v in values if isinstance(v, dict)]
