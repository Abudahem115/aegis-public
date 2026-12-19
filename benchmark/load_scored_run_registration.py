"""Load and authenticate the frozen registration inputs for one scored run."""

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from .build_preregistration import (
    MANIFESTS,
    PREREGISTRATION_SCHEMA_VERSION,
)
from .experiment_abort_error import ExperimentAbortError
from .failure_reasons import ExperimentAbortReason
from .observation import RunContext

# A frozen record that can authenticate a manifest before any engine runs.
RegistrationLoader = Callable[[Path, str, RunContext], dict[str, Any]]


def load_scored_run_registration(
    repository_root: Path,
    manifest_relative_path: str,
    context: RunContext,
) -> dict[str, Any]:
    """Return the registered manifest or abort before any engine invocation."""

    problems: list[tuple[ExperimentAbortReason, str]] = []
    if manifest_relative_path not in MANIFESTS:
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                f"{manifest_relative_path!r} is not a registered manifest.",
            )
        )
    preregistration_path = (
        repository_root / "docs/benchmarks/preregistration.json"
    )
    manifest_path = repository_root / manifest_relative_path
    try:
        preregistration_raw = preregistration_path.read_bytes()
        manifest_raw = manifest_path.read_bytes()
        preregistration_value: object = json.loads(preregistration_raw)
        manifest_value: object = json.loads(manifest_raw)
    except (OSError, json.JSONDecodeError) as error:
        raise ExperimentAbortError(
            [
                (
                    ExperimentAbortReason.PREREGISTRATION_INVALID,
                    f"Registration material is unreadable: {error}.",
                )
            ]
        ) from error
    if not isinstance(preregistration_value, dict) or not isinstance(
        manifest_value, dict
    ):
        raise ExperimentAbortError(
            [
                (
                    ExperimentAbortReason.PREREGISTRATION_INVALID,
                    "Registration and manifest roots must be JSON objects.",
                )
            ]
        )
    preregistration = cast("dict[str, Any]", preregistration_value)
    manifest = cast("dict[str, Any]", manifest_value)
    if preregistration.get("schema_version") != PREREGISTRATION_SCHEMA_VERSION:
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                "The preregistration schema version is not the frozen version.",
            )
        )
    if (
        preregistration.get("g4_status") != "CLOSED"
        or preregistration.get("hash_links_complete") is not True
        or preregistration.get("dataset_commits_complete") is not True
        or preregistration.get("harness_commit_verified") is not True
        or preregistration.get("closure_problem_count") != 0
        or preregistration.get("closure_problems") != []
    ):
        problems.append(
            (
                ExperimentAbortReason.G4_NOT_CLOSED,
                "The persisted preregistration record does not prove G4 closure.",
            )
        )
    if preregistration.get("harness_commit") != context.harness_commit:
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                "The run context does not match the registered harness commit.",
            )
        )
    raw_engine = preregistration.get("engine")
    engine = (
        cast("dict[str, Any]", raw_engine)
        if isinstance(raw_engine, dict)
        else None
    )
    expected_engine = {
        "engine_commit": context.engine_commit,
        "engine_content_sha256": context.engine_content_sha256,
        "image_id": context.image_id,
        "signature_bundle_sha256": context.signature_bundle_sha256,
        "public_key_sha256": context.public_key_sha256,
        "protocol_version": context.protocol_version,
    }
    if not isinstance(engine, dict) or any(
        engine.get(name) != expected
        for name, expected in expected_engine.items()
    ):
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                "The run context does not match the registered engine identity.",
            )
        )
    raw_manifests = preregistration.get("manifests")
    manifests = (
        cast("dict[str, Any]", raw_manifests)
        if isinstance(raw_manifests, dict)
        else None
    )
    raw_record = (
        manifests.get(manifest_relative_path)
        if manifests is not None
        else None
    )
    record = (
        cast("dict[str, Any]", raw_record)
        if isinstance(raw_record, dict)
        else None
    )
    actual_manifest_sha256 = hashlib.sha256(manifest_raw).hexdigest()
    if (
        record is None
        or record.get("present") is not True
        or record.get("sha256") != actual_manifest_sha256
        or record.get("bytes") != len(manifest_raw)
    ):
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                "The selected manifest does not match its preregistered bytes.",
            )
        )
    if record is None or record.get("dataset_commit") != context.dataset_commit:
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                "The run context does not match the registered dataset commit.",
            )
        )
    if problems:
        raise ExperimentAbortError(problems)
    return manifest
