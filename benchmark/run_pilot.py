"""Drive the scored pilot: every sample, five runs, durably recorded.

Observations are appended one line at a time, so a crash 800 scans into a run
loses nothing already measured. Resuming skips only runs whose observation is
already stored, and reports how many it skipped: a resume that silently
re-declared work as done would be indistinguishable from one that never ran it.

Nothing here decides an outcome. Scoring stays in analyze, which reads the
adjudicated three axes and refuses anything less.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from .determinism_result import DETERMINISM_RUN_COUNT
from .load_scored_run_registration import load_scored_run_registration
from .observation import Observation, RunContext
from .observation_serialization import observation_from_dict, observation_to_dict
from .run_sample import run_sample

ScanInvoker = Callable[[list[str]], "tuple[int, str, str]"]
ProgressReporter = Callable[[str, int, int], None]


def run_pilot(
    manifest_relative_path: str,
    *,
    dataset_root: Path,
    observations_path: Path,
    invoke_scan: ScanInvoker,
    context: RunContext,
    repository_root: Path,
    signature_bundle_path: str,
    public_key_path: str,
    engine_image: str = "aegis-scan-engine:0.3.0",
    report_progress: ProgressReporter | None = None,
) -> dict[str, Any]:
    """Execute every registered sample five times and return a run summary.

    The manifest is named, not passed. load_scored_run_registration
    authenticates it against the preregistration, so a driver cannot hand
    the runner a manifest object it assembled itself.
    """

    manifest = load_scored_run_registration(
        repository_root, manifest_relative_path, context
    )
    completed = _completed_runs(observations_path)
    observations_path.parent.mkdir(parents=True, exist_ok=True)
    registered = cast(
        "list[dict[str, Any]]", manifest.get("samples") or []
    )
    samples = [str(entry.get("sample_id")) for entry in registered]
    executed = 0
    resumed = 0

    for sample_id in samples:
        sample_root = dataset_root / sample_id
        for run_index in range(1, DETERMINISM_RUN_COUNT + 1):
            if (sample_id, run_index) in completed:
                resumed += 1
                continue
            observation: Observation = run_sample(
                sample_id,
                sample_root,
                run_index,
                context,
                invoke_scan=invoke_scan,
                source_root=str(repository_root),
                signature_bundle_path=signature_bundle_path,
                public_key_path=public_key_path,
                engine_image=engine_image,
                manifest_relative_path=manifest_relative_path,
                dataset_root=dataset_root,
            )
            _append(observations_path, observation)
            executed += 1
            if report_progress is not None:
                report_progress(sample_id, run_index, executed)

    return {
        "sample_count": len(samples),
        "runs_per_sample": DETERMINISM_RUN_COUNT,
        "expected_runs": len(samples) * DETERMINISM_RUN_COUNT,
        "executed_runs": executed,
        "resumed_runs": resumed,
        "manifest_relative_path": manifest_relative_path,
        "observations_path": str(observations_path),
    }


def load_observations(observations_path: Path) -> list[Observation]:
    """Return every stored observation, rejecting any that no longer parses."""

    if not observations_path.exists():
        return []
    stored: list[Observation] = []
    for number, line in enumerate(
        observations_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            payload: object = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(
                f"{observations_path} line {number} is not valid JSON."
            ) from error
        if not isinstance(payload, dict):
            raise ValueError(
                f"{observations_path} line {number} is not an object."
            )
        stored.append(observation_from_dict(cast("dict[str, Any]", payload)))
    return stored


def _completed_runs(observations_path: Path) -> set[tuple[str, int]]:
    return {
        (observation.sample_id, observation.run_index)
        for observation in load_observations(observations_path)
    }


def _append(observations_path: Path, observation: Observation) -> None:
    """Append one observation immediately, so a crash cannot lose it."""

    line = json.dumps(
        observation_to_dict(observation), sort_keys=True, ensure_ascii=False
    )
    with open(observations_path, "a", encoding="utf-8", newline="\n") as handle:
        handle.write(line + "\n")
        handle.flush()
