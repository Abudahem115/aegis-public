"""Execute the preregistered descriptive RQ6 scaling pilot."""

import argparse
import hashlib
import io
import json
import statistics
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, cast

from core_engine.exceptions import AEGisBaseException
from core_engine.parsers import LanguageId
from local.cli.main import main as cli_main
from local.cli.pipeline_stage import PipelineStage
from local.config import (
    attach_scan_configuration_to_report,
    resolve_scan_configuration,
)
from local.git import attach_scan_scope_to_report
from local.sandbox.run_docker_frontend import run_docker_frontend

from .canonical_json_sha256 import canonical_json_sha256
from .semantic_projection import semantic_projection


def main() -> int:
    """Validate, execute, durably record, and summarize the frozen pilot."""

    parser = argparse.ArgumentParser()
    parser.add_argument("--repository-root", type=Path, default=Path.cwd())
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--signature-bundle", required=True)
    parser.add_argument("--public-key", required=True)
    arguments = parser.parse_args()
    repository_root = arguments.repository_root.resolve(strict=True)
    dataset_root = arguments.dataset_root.resolve(strict=True)
    manifest_path = repository_root / "docs/benchmarks/rq6-performance-manifest.json"
    registration_path = repository_root / "docs/benchmarks/rq6-preregistration.json"
    manifest = cast(
        "dict[str, Any]", json.loads(manifest_path.read_text(encoding="utf-8"))
    )
    registration = cast(
        "dict[str, Any]",
        json.loads(registration_path.read_text(encoding="utf-8")),
    )
    if registration.get("status") != "CLOSED_FOR_EXECUTION":
        raise ValueError("RQ6 preregistration is not closed for execution.")
    registered_manifest = cast("dict[str, Any]", registration["manifest"])
    if hashlib.sha256(manifest_path.read_bytes()).hexdigest() != registered_manifest[
        "sha256"
    ]:
        raise ValueError("RQ6 manifest changed after preregistration.")
    implementation = cast("dict[str, dict[str, Any]]", registration["implementation"])
    for relative_path, expected in implementation.items():
        path = repository_root / relative_path
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected["sha256"]:
            raise ValueError(f"RQ6 implementation changed: {relative_path}.")

    projects = cast("list[dict[str, Any]]", manifest["projects"])
    for project in projects:
        project_root = dataset_root / str(project["project_id"])
        records: list[dict[str, Any]] = []
        for path in sorted(
            project_root.rglob("*.py"),
            key=lambda value: value.relative_to(project_root).as_posix(),
        ):
            raw = path.read_bytes()
            records.append(
                {
                    "path": path.relative_to(project_root).as_posix(),
                    "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
        if (
            len(records) != project["source_file_count"]
            or sum(item["bytes"] for item in records) != project["source_bytes"]
            or hashlib.sha256(
                json.dumps(
                    records,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
            != project["source_set_sha256"]
        ):
            raise ValueError(f"RQ6 source set changed: {project['project_id']}.")

    first_project = dataset_root / str(projects[0]["project_id"])
    engine = cast("dict[str, str]", registration["engine"])
    direct = run_docker_frontend(
        str(first_project),
        LanguageId.PYTHON,
        PipelineStage.VERIFICATION,
        "scan",
        0,
        image_reference=engine["image_reference"],
        signing_key_path=arguments.public_key,
        signature_path=arguments.signature_bundle,
    )
    resolved = resolve_scan_configuration(
        str(first_project), "python", project_configuration_enabled=False
    )
    direct_report = attach_scan_scope_to_report(
        attach_scan_configuration_to_report(direct.report, resolved), None
    )
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        public_exit_code = cli_main(
            [
                "scan",
                str(first_project),
                "--language",
                "python",
                "--no-config",
                "--isolation",
                "container",
                "--engine-image",
                engine["image_reference"],
                "--signing-key",
                arguments.public_key,
                "--signature-bundle",
                arguments.signature_bundle,
                "--format",
                "json",
            ]
        )
    public_report = cast("dict[str, Any]", json.loads(stdout.getvalue()))
    direct_projection = semantic_projection(direct_report)
    public_projection = semantic_projection(public_report)
    if direct_projection != public_projection:
        raise ValueError("RQ6 direct-controller/public-CLI parity preflight failed.")
    parity = {
        "passed": True,
        "project_id": projects[0]["project_id"],
        "public_exit_code": public_exit_code,
        "semantic_projection_sha256": canonical_json_sha256(direct_projection),
    }

    results_root = repository_root / "docs/benchmarks/results"
    observations_path = results_root / "rq6-performance-observations.jsonl"
    completed: set[tuple[str, int]] = set()
    if observations_path.exists():
        for line_number, line in enumerate(
            observations_path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            stored = json.loads(line)
            key = (str(stored["project_id"]), int(stored["run_index"]))
            if key in completed:
                raise ValueError(
                    f"Duplicate RQ6 observation at line {line_number}: {key}."
                )
            completed.add(key)
    observations_path.parent.mkdir(parents=True, exist_ok=True)
    for project in projects:
        project_id = str(project["project_id"])
        project_root = dataset_root / project_id
        for run_index in range(1, int(manifest["runs_per_project"]) + 1):
            if (project_id, run_index) in completed:
                continue
            try:
                execution = run_docker_frontend(
                    str(project_root),
                    LanguageId.PYTHON,
                    PipelineStage.VERIFICATION,
                    "scan",
                    0,
                    image_reference=engine["image_reference"],
                    signing_key_path=arguments.public_key,
                    signature_path=arguments.signature_bundle,
                )
                observation = {
                    "project_id": project_id,
                    "size_stratum": project["size_stratum"],
                    "source_file_count": project["source_file_count"],
                    "source_bytes": project["source_bytes"],
                    "source_set_sha256": project["source_set_sha256"],
                    "run_index": run_index,
                    "status": "passed",
                    "phase_timings_seconds": {
                        item.phase.value: item.duration_seconds
                        for item in execution.phase_timings
                    },
                    "controller_wall_seconds": execution.total_duration_seconds,
                    "peak_memory_bytes": execution.peak_memory_bytes,
                    "semantic_projection_sha256": canonical_json_sha256(
                        semantic_projection(execution.report)
                    ),
                    "failure": None,
                }
            except (AEGisBaseException, OSError, TypeError, ValueError) as error:
                observation = {
                    "project_id": project_id,
                    "size_stratum": project["size_stratum"],
                    "source_file_count": project["source_file_count"],
                    "source_bytes": project["source_bytes"],
                    "source_set_sha256": project["source_set_sha256"],
                    "run_index": run_index,
                    "status": "failed",
                    "phase_timings_seconds": None,
                    "controller_wall_seconds": None,
                    "peak_memory_bytes": None,
                    "semantic_projection_sha256": None,
                    "failure": f"{type(error).__name__}: {error}",
                }
            with observations_path.open(
                "a", encoding="utf-8", newline="\n"
            ) as handle:
                handle.write(
                    json.dumps(observation, sort_keys=True, ensure_ascii=False) + "\n"
                )
                handle.flush()
            print(f"{project_id} run {run_index}: {observation['status']}", flush=True)

    observations = [
        cast("dict[str, Any]", json.loads(line))
        for line in observations_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    expected_count = len(projects) * int(manifest["runs_per_project"])
    keys = {(str(item["project_id"]), int(item["run_index"])) for item in observations}
    if len(observations) != expected_count or len(keys) != expected_count:
        raise ValueError("RQ6 observation set is incomplete or duplicated.")

    summaries: dict[str, Any] = {}
    groups = {
        **{
            str(project["project_id"]): [
                item
                for item in observations
                if item["project_id"] == project["project_id"]
            ]
            for project in projects
        },
        **{
            f"stratum::{stratum}": [
                item
                for item in observations
                if item["size_stratum"] == stratum
            ]
            for stratum in ("small", "medium", "large")
        },
    }
    for name, items in groups.items():
        passed = [item for item in items if item["status"] == "passed"]
        fields: dict[str, list[float]] = {}
        for item in passed:
            timings = cast("dict[str, float]", item["phase_timings_seconds"])
            for phase, duration in timings.items():
                fields.setdefault(f"phase::{phase}", []).append(float(duration))
            fields.setdefault("controller_wall", []).append(
                float(item["controller_wall_seconds"])
            )
            if item["peak_memory_bytes"] is not None:
                fields.setdefault("peak_memory_bytes", []).append(
                    float(item["peak_memory_bytes"])
                )
        summaries[name] = {
            "run_count": len(items),
            "passed_run_count": len(passed),
            "failed_run_count": len(items) - len(passed),
            "measurements": {
                field: {
                    "minimum": min(values),
                    "median": statistics.median(values),
                    "maximum": max(values),
                }
                for field, values in sorted(fields.items())
            },
        }
    report = {
        "schema_version": "aegis.rq6-performance-results/1.0.0",
        "generated_date": "2026-09-02",
        "status": (
            "COMPLETE"
            if all(item["status"] == "passed" for item in observations)
            else "COMPLETE_WITH_FAILURES"
        ),
        "registration_sha256": hashlib.sha256(
            registration_path.read_bytes()
        ).hexdigest(),
        "manifest_sha256": registered_manifest["sha256"],
        "parity_preflight": parity,
        "observation_file": {
            "path": "docs/benchmarks/results/rq6-performance-observations.jsonl",
            "bytes": len(observations_path.read_bytes()),
            "sha256": hashlib.sha256(observations_path.read_bytes()).hexdigest(),
            "run_count": len(observations),
        },
        "summaries": summaries,
        "claim_boundary": manifest["reporting"]["claim_boundary"],
    }
    report["result_payload_sha256"] = canonical_json_sha256(report)
    report_path = results_root / "rq6-performance-results.json"
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(report["status"])
    print(report["result_payload_sha256"])
    return 0 if report["status"] == "COMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
