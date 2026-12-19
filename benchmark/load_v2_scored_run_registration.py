"""Authenticate the v2 manifest against the closed v2 preregistration.

The runner never trusts a manifest a driver hands it. It names the manifest,
and this loads the bytes the closed record pinned, refusing before any
container starts if the corpus, the engine identity or the record itself has
moved since the experiment was closed.
"""

import hashlib
import json
from pathlib import Path
from typing import Any, cast

from .experiment_abort_error import ExperimentAbortError
from .failure_reasons import ExperimentAbortReason
from .observation import RunContext

V2_PREREGISTRATION_PATH = "docs/benchmarks/rq12-v2-preregistration.json"
V2_MANIFEST_PATH = "docs/benchmarks/rq12-v2-manifest.json"
V2_SCHEMA_VERSION = "aegis.rq12-v2-preregistration/1.0.0"


def load_v2_scored_run_registration(
    repository_root: Path,
    manifest_relative_path: str,
    context: RunContext,
) -> dict[str, Any]:
    """Return the registered v2 manifest, or abort before any engine runs."""

    problems: list[tuple[ExperimentAbortReason, str]] = []
    if manifest_relative_path != V2_MANIFEST_PATH:
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                f"{manifest_relative_path!r} is not the registered v2 manifest.",
            )
        )
    record_path = repository_root / V2_PREREGISTRATION_PATH
    manifest_path = repository_root / manifest_relative_path
    try:
        record = cast(
            "dict[str, Any]", json.loads(record_path.read_text("utf-8"))
        )
        manifest_raw = manifest_path.read_bytes()
        manifest = cast("dict[str, Any]", json.loads(manifest_raw))
    except (OSError, json.JSONDecodeError) as error:
        raise ExperimentAbortError(
            [
                (
                    ExperimentAbortReason.PREREGISTRATION_INVALID,
                    f"v2 registration material is unreadable: {error}.",
                )
            ]
        ) from error

    if record.get("schema_version") != V2_SCHEMA_VERSION:
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                "The v2 preregistration schema version is not the frozen one.",
            )
        )
    if record.get("status") != "CLOSED_FOR_EXECUTION":
        problems.append(
            (
                ExperimentAbortReason.G4_NOT_CLOSED,
                "The v2 preregistration is not closed for execution.",
            )
        )
    if not manifest.get("frozen"):
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                "The v2 corpus is not frozen.",
            )
        )

    documents = cast("dict[str, Any]", record.get("documents") or {})
    pinned = cast("dict[str, Any]", documents.get(manifest_relative_path) or {})
    if (
        pinned.get("sha256") != hashlib.sha256(manifest_raw).hexdigest()
        or pinned.get("bytes") != len(manifest_raw)
    ):
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                "The v2 manifest does not match its preregistered bytes.",
            )
        )

    engine = cast("dict[str, Any]", record.get("engine") or {})
    if (
        engine.get("commit") != context.engine_commit
        or engine.get("content_sha256") != context.engine_content_sha256
        or engine.get("image_id") != context.image_id
    ):
        problems.append(
            (
                ExperimentAbortReason.PREREGISTRATION_INVALID,
                "The run context does not match the registered engine identity.",
            )
        )
    if problems:
        raise ExperimentAbortError(problems)
    return manifest
