"""Non-scored pre-G4 smoke test of the measurement path.

Separate from run_sample by design. The scored runner refuses to execute until
the manifest is frozen, G4 is closed, and every adjudication is approved; none
of that is true before G4, and weakening it to permit a rehearsal would remove
the guarantee it exists to give. This entry point instead runs a throwaway
fixture that is proven not to be benchmark material.

Everything it produces is stamped scored=false and
purpose=pre_g4_smoke_test, and none of it may inform a benchmark metric or a
thesis result: not the verdict, not the runtime, not the memory, not the
findings. It exercises the path, not the engine.
"""

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from .build_observation import build_observation
from .frozen_candidate import FrozenCandidate
from .observation import RunContext
from .pilot_candidate import PILOT_CANDIDATE
from .smoke_fixture_guard import assert_fixture_is_not_benchmark_material
from .validate_observation import validate_observation
from .validate_report_schema import validate_report_schema
from .verify_engine_identity import verify_engine_identity

SMOKE_PURPOSE = "pre_g4_smoke_test"
ScanInvoker = Callable[[list[str]], "tuple[int, str, str]"]


def run_smoke_test(
    sample_id: str,
    fixture_root: Path,
    context: RunContext,
    *,
    invoke_scan: ScanInvoker,
    repository_root: Path,
    signature_bundle_path: str,
    public_key_path: str,
    engine_image: str = "aegis-scan-engine:0.3.0",
    candidate: FrozenCandidate = PILOT_CANDIDATE,
) -> dict[str, Any]:
    """Exercise the full measurement path on a throwaway fixture."""

    assert_fixture_is_not_benchmark_material(
        sample_id, fixture_root, repository_root=repository_root
    )
    verify_engine_identity(
        candidate,
        source_root=str(repository_root),
        observed_image_id=context.image_id,
        signature_bundle_path=signature_bundle_path,
        public_key_path=public_key_path,
    )
    arguments = [
        "scan",
        str(fixture_root),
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

    decoded: object = json.loads(stdout)
    if not isinstance(decoded, dict):
        raise ValueError(f"Smoke scan produced no report object. stderr: {stderr}")
    report = cast("dict[str, Any]", decoded)
    validate_report_schema(report, exit_code=exit_code)

    observation = build_observation(
        sample_id,
        1,
        context,
        exit_code=exit_code,
        raw_stdout=stdout,
        report=report,
        wall_seconds=elapsed,
    )
    validate_observation(observation)
    return {
        "scored": False,
        "purpose": SMOKE_PURPOSE,
        "warning": (
            "Non-scored rehearsal of the measurement path. No value here may "
            "appear in any benchmark metric or thesis result."
        ),
        "sample_id": sample_id,
        "exit_code": exit_code,
        "report_schema_version": report.get("schema_version"),
        "observation_schema_version": observation.schema_version,
        "analysis_sha256": observation.analysis_sha256,
        "raw_report_sha256": observation.raw_report_sha256,
        "image_id": context.image_id,
        "engine_content_sha256": context.engine_content_sha256,
    }
