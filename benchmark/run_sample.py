"""Execute one sample through the signed container path and record it.

Invocation goes through the public CLI argument surface, never through
run_docker_frontend, so no semantic-parity preflight is required; a test locks
that so switching to the direct path forces the parity work first.

Two gates run before every sample rather than once per session. The engine
preflight catches an image or bundle that changed midway, which would
otherwise split results across two engines. The experiment preconditions
catch an unfrozen manifest, an open G4, or an unapproved adjudication, none of
which may produce a scored observation.
"""

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from .build_observation import build_observation
from .frozen_candidate import FrozenCandidate
from .load_scored_run_registration import (
    RegistrationLoader,
    load_scored_run_registration,
)
from .observation import Observation, RunContext
from .pilot_candidate import PILOT_CANDIDATE
from .validate_experiment_preconditions import (
    validate_experiment_preconditions,
)
from .validate_observation import validate_observation
from .validate_report_schema import ReportSchemaError, validate_report_schema
from .validate_sample_identity import validate_sample_identity
from .verify_engine_identity import verify_engine_identity

ScanInvoker = Callable[[list[str]], "tuple[int, str, str]"]


def run_sample(
    sample_id: str,
    sample_root: Path,
    run_index: int,
    context: RunContext,
    *,
    invoke_scan: ScanInvoker,
    source_root: str,
    signature_bundle_path: str,
    public_key_path: str,
    engine_image: str = "aegis-scan-engine:0.3.0",
    candidate: FrozenCandidate = PILOT_CANDIDATE,
    manifest_relative_path: str,
    dataset_root: Path,
    load_registration: RegistrationLoader = load_scored_run_registration,
) -> Observation:
    """Return one observation, or refuse to run at all.

    `load_registration` selects which frozen record authenticates the
    manifest. It defaults to the v1 preregistration, so the pilot path is
    unchanged; a later experiment supplies its own loader rather than having
    this function trust a manifest a driver assembled itself.
    """

    manifest = load_registration(
        Path(source_root), manifest_relative_path, context
    )
    validate_sample_identity(
        sample_id, sample_root, manifest, dataset_root=dataset_root
    )
    validate_experiment_preconditions(manifest, dataset_root=dataset_root)
    verify_engine_identity(
        candidate,
        source_root=source_root,
        observed_image_id=context.image_id,
        signature_bundle_path=signature_bundle_path,
        public_key_path=public_key_path,
    )
    arguments = [
        "scan",
        str(sample_root),
        "--isolation",
        "container",
        "--engine-image",
        engine_image,
        "--signing-key",
        public_key_path,
        "--signature-bundle",
        signature_bundle_path,
        "--format",
        "json",
        "--benchmark-evidence",
    ]
    started = time.monotonic()
    exit_code, stdout, stderr = invoke_scan(arguments)
    elapsed = max(0.0, time.monotonic() - started)
    report: dict[str, Any] | None
    failure: str | None = None
    try:
        decoded: object = json.loads(stdout)
        if not isinstance(decoded, dict):
            report, failure = None, "Report root was not a JSON object."
        else:
            report = cast("dict[str, Any]", decoded)
            if "coverage" not in report:
                report, failure = None, "Report omitted the coverage block."
    except json.JSONDecodeError:
        report = None
        failure = f"Report was not valid JSON. stderr: {stderr[:400]}"
    if report is not None:
        # A structurally wrong report must not become a scored security
        # answer. Rejecting it here turns it into an explicit tool failure
        # instead of a silently malformed observation.
        try:
            validate_report_schema(report, exit_code=exit_code)
        except ReportSchemaError as error:
            report, failure = None, str(error)
    observation = build_observation(
        sample_id,
        run_index,
        context,
        exit_code=exit_code,
        raw_stdout=stdout,
        report=report,
        wall_seconds=elapsed,
        failure_detail=failure,
    )
    validate_observation(observation)
    return observation
