"""Run the preregistered development preview with unchanged frozen engine APIs."""

from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from benchmark.canonical_json_sha256 import canonical_json_sha256
from core_engine.exceptions import AEGisBaseException
from core_engine.parsers import LanguageId
from local.cli.patch_run_to_dict import patch_run_to_dict
from local.patching.local_patch_run import LocalPatchRun
from local.patching.run_patch_preview import run_patch_preview

from .append_event import append_event
from .evaluate_proposal import evaluate_proposal
from .measurement_summary import measurement_summary
from .run_case_suite import run_case_suite
from .validate_measurement_manifest import validate_measurement_manifest
from .validate_measurement_results import validate_measurement_results
from .validate_security_controls import validate_security_controls


def run_measurement(
    root: Path,
    manifest: dict[str, Any],
    controls: dict[str, Any],
    event_log: TextIO | None = None,
    preview_runner: Callable[..., LocalPatchRun] = run_patch_preview,
    suite_runner: Callable[..., dict[str, Any]] = run_case_suite,
) -> dict[str, Any]:
    """Never execute applications on the host, select a winner, or approve a write."""
    validate_measurement_manifest(root, manifest)
    validate_security_controls(manifest, controls)
    samples: list[dict[str, Any]] = []
    for sample_id in manifest["sample_ids"]:
        validate_measurement_manifest(root, manifest, verify_git=False)
        project = root / "benchmark/datasets/rq5-patch-v2" / sample_id
        sample: dict[str, Any] = {
            "sample_id": sample_id,
            "status": "not_run",
            "proposals": [],
            "baseline_tests": {},
        }
        # A typed preview failure is retained, never mistaken for zero findings.
        try:
            preview = preview_runner(
                str(project), LanguageId.PYTHON, manifest["proposal_limit"]
            )
        except (AEGisBaseException, OSError, RuntimeError, ValueError) as error:
            sample.update(status="preview_error", error_type=type(error).__name__)
            samples.append(sample)
            append_event(event_log, {"event": "sample", "record": sample})
            continue
        validate_measurement_manifest(root, manifest, verify_git=False)
        raw = patch_run_to_dict(preview)
        # The public preview's absolute project root is deliberately not retained.
        summary: dict[str, Any] = {
            key: value for key, value in raw.items() if key != "project"
        }
        append_event(
            event_log, {"event": "preview", "sample_id": sample_id, "report": summary}
        )
        sample["findings"] = summary["findings"]
        sample["produced_proposal_count"] = len(preview.evaluations)
        if len(summary["proposals"]) != len(preview.evaluations):
            raise ValueError(
                "Serialized proposal inventory differs from the real preview."
            )
        for axis in ("functional", "integration"):
            validate_measurement_manifest(root, manifest, verify_git=False)
            sample["baseline_tests"][axis] = suite_runner(
                root, sample_id, axis, manifest["functional_test_image"]
            )
            validate_measurement_manifest(root, manifest, verify_git=False)
        valid = all(
            result["status"] == "passed" for result in sample["baseline_tests"].values()
        )
        sample["status"] = "evaluated" if valid else "invalid_baseline"
        for evaluation, proposal in zip(
            preview.evaluations, summary["proposals"], strict=True
        ):
            record = evaluate_proposal(
                root,
                manifest,
                sample_id,
                evaluation,
                proposal,
                valid,
                event_log,
                suite_runner,
            )
            sample["proposals"].append(record)
        samples.append(sample)
        append_event(event_log, {"event": "sample", "record": sample})
    validate_measurement_manifest(root, manifest, verify_git=False)
    totals = measurement_summary(samples)
    complete = not (
        totals["invalid_or_unmeasured_samples"]
        or totals["deferred_findings"]
        or totals["test_tool_errors"]
    )
    report: dict[str, Any] = {
        "schema_version": "aegis.rq5-development-measurement/2.0.0",
        "status": "DEVELOPMENT_MEASUREMENT_COMPLETE"
        if complete
        else "DEVELOPMENT_MEASUREMENT_INCOMPLETE",
        "manifest_payload_sha256": manifest["manifest_payload_sha256"],
        "controls_payload_sha256": controls["result_payload_sha256"],
        "analysis_isolation": manifest["analysis_isolation"],
        "human_sample_review": "NOT_RECORDED",
        "academic_benchmark_closed": False,
        "final_patch_write_authorized": False,
        "write_performed": False,
        "samples": samples,
        "summary": totals,
    }
    report["result_payload_sha256"] = canonical_json_sha256(report)
    validate_measurement_results(manifest, controls, report)
    return report
