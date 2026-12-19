"""Require the complete, pinned-image qualification matrix before measurement."""

from typing import Any

from benchmark.canonical_json_sha256 import canonical_json_sha256

from .control_expectations import control_expectations


def validate_security_controls(
    manifest: dict[str, Any], report: dict[str, Any]
) -> None:
    """Reject missing, duplicated, unrelated or error-based control evidence."""
    payload = {
        key: value for key, value in report.items() if key != "result_payload_sha256"
    }
    if (
        report.get("result_payload_sha256") != canonical_json_sha256(payload)
        or report.get("manifest_payload_sha256") != manifest["manifest_payload_sha256"]
        or report.get("schema_version") != "aegis.rq5-security-controls/2.0.0"
        or report.get("status") != "CONTROLS_PASSED_NOT_SCORED"
    ):
        raise ValueError("Control evidence hash, manifest or status is invalid.")
    expected = control_expectations(manifest["sample_ids"])
    seen: set[tuple[str, str, str]] = set()
    for record in report["records"]:
        key = (record["sample_id"], record["variant"], record["axis"])
        result = record["result"]
        status = expected.get(key)
        if (
            key in seen
            or status is None
            or record["expected_status"] != status
            or result["status"] != status
        ):
            raise ValueError("Control matrix contains a missing or invalid outcome.")
        if (
            result["tests_discovered"] is not True
            or type(result["container_exit_code"]) is not int
            or result["container_exit_code"] != (0 if status == "passed" else 1)
            or result["image_id"] != manifest["functional_test_image"]
            or result["image_reference"] != manifest["functional_test_image"]
            or result["runner_id"] != "aegis.python.unittest-discovery@1.0.0"
            or result["phase"] != ("baseline" if key[1] == "original" else "patched")
        ):
            raise ValueError(
                "Control outcome lacks pinned, actually-executed test evidence."
            )
        seen.add(key)
    if seen != set(expected) or len(seen) != 30:
        raise ValueError("Control evidence is incomplete.")
