"""Inventory every non-engine input that can affect this development score."""

import hashlib
from pathlib import Path
from typing import Any


def manifest_files(root: Path) -> dict[str, dict[str, Any]]:
    """Hash exact source/data bytes without importing experimental applications."""
    paths: set[Path] = set()
    for relative in (
        "benchmark/rq5_measurement",
        "benchmark/rq5",
        "benchmark/audit",
        "benchmark/datasets/rq5-patch-v2",
        "benchmark/datasets/rq5-security-v2",
    ):
        package = root / relative
        for path in package.rglob("*"):
            if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
                raise ValueError("Experiment input must not escape through a link.")
            if (
                path.is_file()
                and "__pycache__" not in path.parts
                and path.suffix != ".pyc"
            ):
                paths.add(path)
    for relative in (
        "benchmark/canonical_json_sha256.py",
        "benchmark/engine_content_hash.py",
        "benchmark/pilot_candidate.py",
        "benchmark/frozen_candidate.py",
        "docs/benchmarks/rq5-acceptance-policy-v2.md",
        "docs/benchmarks/rq5-v2-instrument-draft.json",
        "docs/benchmarks/results/rq5-v2-instrument-controls.json",
        "docs/benchmarks/rq5-v2-technical-review.md",
        "docs/benchmarks/rq5-v2-development-protocol.md",
        "tests/unit/test_rq5_v2_measurement.py",
    ):
        paths.add(root / relative)
    result: dict[str, dict[str, Any]] = {}
    for path in sorted(paths):
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("Experiment input must remain inside the repository.")
        raw = path.read_bytes()
        result[path.relative_to(root).as_posix()] = {
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    return result
