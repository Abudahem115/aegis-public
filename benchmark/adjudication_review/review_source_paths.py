"""Resolve bounded source files for one blind-review sample."""

import re
from pathlib import Path

from .constants import MAX_REVIEW_SOURCE_BYTES
from .review_candidate import ReviewCandidate


def review_source_paths(
    project_root: Path,
    candidate: ReviewCandidate,
    external_root: Path | None,
) -> tuple[Path, ...]:
    """Return regular contained Python sources without consulting engine output."""

    sample_id = candidate.row["sample_id"]
    if candidate.origin == "synthetic":
        if not re.fullmatch(r"AEGIS-ADV-CWE(?:78|94)-\d{4}", sample_id):
            raise ValueError(f"Unexpected synthetic sample id: {sample_id}.")
        dataset_root = (
            project_root / "benchmark" / "datasets" / "rq12-adversarial"
        ).resolve(strict=True)
        unresolved_source_root = dataset_root / sample_id
        if unresolved_source_root.is_symlink():
            raise ValueError(f"Unsafe synthetic sample root: {sample_id}.")
        source_root = unresolved_source_root.resolve(strict=True)
        if not source_root.is_relative_to(dataset_root):
            raise ValueError(f"Synthetic sample escapes the dataset: {sample_id}.")
        paths = tuple(sorted(source_root.rglob("*.py")))
    else:
        if external_root is None:
            raise ValueError(
                "External samples require --external-root pointing to BenchmarkPython."
            )
        source_root = (external_root / "testcode").resolve(strict=True)
        prefix = "AEGIS-RQ3-OWASP-"
        upstream_id = sample_id.removeprefix(prefix)
        if not sample_id.startswith(prefix) or not re.fullmatch(
            r"BenchmarkTest\d+", upstream_id
        ):
            raise ValueError(f"Unexpected external sample id: {sample_id}.")
        paths = (source_root / f"{upstream_id}.py",)
    if not paths:
        raise ValueError(f"No Python source exists for {sample_id}.")
    for path in paths:
        resolved = path.resolve(strict=True)
        if (
            path.is_symlink()
            or not resolved.is_relative_to(source_root)
            or not resolved.is_file()
            or resolved.stat().st_size > MAX_REVIEW_SOURCE_BYTES
        ):
            raise ValueError(f"Unsafe or oversized review source: {path}.")
    return paths
