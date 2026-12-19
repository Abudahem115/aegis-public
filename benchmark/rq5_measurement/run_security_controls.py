"""Qualify differential attack, behavior and integration oracles before scoring."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from benchmark.canonical_json_sha256 import canonical_json_sha256

from .control_expectations import control_expectations
from .run_case_suite import run_case_suite
from .validate_measurement_manifest import validate_measurement_manifest


def run_security_controls(
    root: Path,
    manifest: dict[str, Any],
    suite_runner: Callable[..., dict[str, Any]] = run_case_suite,
) -> dict[str, Any]:
    """Reference controls are instrumentation, never generated repairs."""
    validate_measurement_manifest(root, manifest)
    assets = root / "benchmark/datasets/rq5-security-v2"
    cases = json.loads((assets / "cases.json").read_text(encoding="utf-8"))
    draft = json.loads(
        (root / "docs/benchmarks/rq5-v2-instrument-draft.json").read_text(
            encoding="utf-8"
        )
    )
    blocked = {
        sample["sample_id"]: sample["controls"][0] for sample in draft["samples"]
    }
    records: list[dict[str, Any]] = []
    for (sample_id, variant, axis), expected in control_expectations(
        manifest["sample_ids"]
    ).items():
        validate_measurement_manifest(root, manifest, verify_git=False)
        relative = (
            None if variant == "original" else cases[sample_id]["target_module"] + ".py"
        )
        replacement = None
        if variant == "reference":
            replacement = (assets / cases[sample_id]["reference_file"]).read_bytes()
        elif variant == "block_all":
            replacement = blocked[sample_id]["replacement_source"].encode("utf-8")
        result = suite_runner(
            root,
            sample_id,
            axis,
            manifest["functional_test_image"],
            relative,
            replacement,
        )
        validate_measurement_manifest(root, manifest, verify_git=False)
        records.append(
            {
                "sample_id": sample_id,
                "variant": variant,
                "axis": axis,
                "expected_status": expected,
                "result": result,
            }
        )
    report: dict[str, Any] = {
        "schema_version": "aegis.rq5-security-controls/2.0.0",
        "manifest_payload_sha256": manifest["manifest_payload_sha256"],
        "status": "CONTROLS_PASSED_NOT_SCORED"
        if len(records) == 30
        and all(
            record["result"]["status"] == record["expected_status"]
            for record in records
        )
        else "CONTROLS_NOT_PASSED",
        "records": records,
    }
    report["result_payload_sha256"] = canonical_json_sha256(report)
    return report
