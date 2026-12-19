"""Measure every proposal on the same three contracts, without security filtering."""

from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from core_engine.patchers.contracts.patch_outcome_contract_error import (
    patch_outcome_contract_error,
)
from local.benchmark.project_verification_benchmark_evidence import (
    project_verification_benchmark_evidence,
)
from local.patching.patch_evaluation import PatchEvaluation

from .append_event import append_event
from .run_case_suite import run_case_suite
from .validate_measurement_manifest import validate_measurement_manifest


def evaluate_proposal(
    root: Path,
    manifest: dict[str, Any],
    sample_id: str,
    evaluation: PatchEvaluation,
    summary: dict[str, Any],
    baseline_valid: bool,
    event_log: TextIO | None = None,
    suite_runner: Callable[..., dict[str, Any]] = run_case_suite,
) -> dict[str, Any]:
    """Static uncertainty remains uncertainty even if the finite attack tests pass."""
    error = patch_outcome_contract_error(evaluation.outcome)
    if error is not None:
        raise ValueError(f"Malformed engine proposal outcome: {error}")
    outcome = evaluation.outcome
    record: dict[str, Any] = {
        "proposal": summary,
        "patched_source": outcome.attempts[-1].patched_snapshot.content.decode("utf-8"),
        "baseline_valid": baseline_valid,
        "status": "evaluated" if baseline_valid else "invalid_baseline",
        "reverification_evidence": [
            project_verification_benchmark_evidence(
                attempt.reverification_result,
                str(root / "benchmark/datasets/rq5-patch-v2" / sample_id),
            )
            for attempt in outcome.attempts
        ],
        "tests": {},
    }
    append_event(
        event_log,
        {"event": "proposal_retained", "sample_id": sample_id, "record": record},
    )
    if baseline_valid:
        for axis in ("functional", "integration", "security"):
            validate_measurement_manifest(root, manifest, verify_git=False)
            result = suite_runner(
                root,
                sample_id,
                axis,
                manifest["functional_test_image"],
                evaluation.relative_path,
                outcome.attempts[-1].patched_snapshot.content,
            )
            validate_measurement_manifest(root, manifest, verify_git=False)
            record["tests"][axis] = result
            append_event(
                event_log,
                {
                    "event": "proposal_axis",
                    "sample_id": sample_id,
                    "proposal_id": outcome.proposal.proposal_id,
                    "axis": axis,
                    "result": result,
                },
            )
    return record
