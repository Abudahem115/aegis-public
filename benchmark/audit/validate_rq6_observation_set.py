"""Validate the exact recorded RQ6 run set without invoking any scanner."""

import math
import re
from typing import Any, cast


def validate_rq6_observation_set(
    observations: list[dict[str, Any]],
    projects: list[dict[str, Any]],
    runs_per_project: int = 5,
) -> dict[str, int]:
    """Reject substituted runs, metadata drift, and invalid measurements.

    This checks retained fields only. It cannot reconstruct per-run image,
    signature, or memory-method provenance that the old runner did not retain.
    """

    if type(runs_per_project) is not int or runs_per_project != 5:
        raise ValueError("The pilot requires exactly five runs per project.")
    by_id: dict[str, dict[str, Any]] = {}
    for project in projects:
        project_id = project.get("project_id")
        if not isinstance(project_id, str) or not project_id or project_id in by_id:
            raise ValueError("Missing or duplicate manifest project identity.")
        by_id[project_id] = project
    if not by_id:
        raise ValueError("An empty project set is not a completed experiment.")
    expected = {(project_id, run) for project_id in by_id for run in range(1, 6)}
    seen: set[tuple[str, int]] = set()
    hashes: dict[str, set[str]] = {project_id: set() for project_id in by_id}
    successes: dict[str, int] = dict.fromkeys(by_id, 0)
    failed = 0
    phases = {"discovery", "validation", "parsers", "linking", "verification"}
    for item in observations:
        project_id, run = item.get("project_id"), item.get("run_index")
        if not isinstance(project_id, str) or type(run) is not int:
            raise ValueError("Invalid observation run identity.")
        key = (project_id, run)
        if key not in expected or key in seen:
            raise ValueError("Unexpected or duplicate observation run identity.")
        seen.add(key)
        project = by_id[project_id]
        for field in (
            "size_stratum",
            "source_file_count",
            "source_bytes",
            "source_set_sha256",
        ):
            if type(item.get(field)) is not type(project.get(field)) or item.get(
                field
            ) != project.get(field):
                raise ValueError(f"Observation manifest mismatch: {field}")
        if item.get("status") == "failed":
            if not isinstance(item.get("failure"), str) or not item["failure"].strip():
                raise ValueError("Failed observation must retain its failure.")
            if any(
                item.get(field) is not None
                for field in (
                    "phase_timings_seconds",
                    "controller_wall_seconds",
                    "peak_memory_bytes",
                    "semantic_projection_sha256",
                )
            ):
                raise ValueError(
                    "Failed observation must not masquerade as a measured success."
                )
            failed += 1
            continue
        if item.get("status") != "passed" or item.get("failure") is not None:
            raise ValueError("Invalid observation status.")
        timings = item.get("phase_timings_seconds")
        if not isinstance(timings, dict):
            raise ValueError("Successful runs must retain a timing mapping.")
        timings = cast("dict[str, Any]", timings)
        if set(timings) != phases:
            raise ValueError(
                "Every successful run must retain exactly five phase timings."
            )
        durations: list[Any] = [*timings.values(), item.get("controller_wall_seconds")]
        for duration in durations:
            if type(duration) not in (int, float):
                raise ValueError("Timing must be numeric and not boolean.")
            if not math.isfinite(duration) or duration < 0:
                raise ValueError("Timing must be finite, non-negative, and numeric.")
        peak = item.get("peak_memory_bytes")
        if type(peak) is not int or peak <= 0:
            raise ValueError(
                "An exact peak-memory measurement must be a positive integer."
            )
        digest = item.get("semantic_projection_sha256")
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("Missing or invalid semantic digest.")
        hashes[project_id].add(digest)
        successes[project_id] += 1
    if seen != expected:
        raise ValueError("Incomplete observation set.")
    return {
        "runs": len(observations),
        "failed_runs": failed,
        "projects": len(by_id),
        "semantically_deterministic_projects": sum(
            successes[key] == 5 and len(value) == 1 for key, value in hashes.items()
        ),
    }
