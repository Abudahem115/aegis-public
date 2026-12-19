"""Canonical identity for one local patch qualification record."""

from hashlib import sha256

from .functional_test_result import FunctionalTestResult


def patch_qualification_id(
    schema_version: str,
    project_root: str,
    language_id: str,
    relative_path: str,
    baseline_source_set_sha256: str,
    patched_source_set_sha256: str,
    outcome_id: str,
    baseline_test: FunctionalTestResult,
    patched_test: FunctionalTestResult,
    state: str,
) -> str:
    """Hash every field that changes local apply qualification meaning."""

    fields = (
        schema_version,
        project_root,
        language_id,
        relative_path,
        baseline_source_set_sha256,
        patched_source_set_sha256,
        outcome_id,
        baseline_test.phase.value,
        baseline_test.status.value,
        baseline_test.image_reference,
        baseline_test.image_id,
        baseline_test.runner_id,
        str(baseline_test.container_exit_code),
        str(baseline_test.tests_discovered),
        repr(float(baseline_test.duration_seconds)),
        baseline_test.detail,
        baseline_test.behavior_contract_sha256,
        patched_test.phase.value,
        patched_test.status.value,
        patched_test.image_reference,
        patched_test.image_id,
        patched_test.runner_id,
        str(patched_test.container_exit_code),
        str(patched_test.tests_discovered),
        repr(float(patched_test.duration_seconds)),
        patched_test.detail,
        patched_test.behavior_contract_sha256,
        state,
    )
    payload = b"".join(
        len(value.encode("utf-8")).to_bytes(8, "big") + value.encode("utf-8")
        for value in fields
    )
    return f"patch-qualification:{sha256(payload).hexdigest()}"
