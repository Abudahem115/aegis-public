"""One recorded observation of a single scan run, per protocol section 5."""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class RunContext:
    """Identities frozen for the whole experiment, constant across runs."""

    engine_commit: str
    engine_content_sha256: str
    image_id: str
    signature_bundle_sha256: str
    public_key_sha256: str
    dataset_commit: str
    harness_commit: str
    protocol_version: str


@dataclass(frozen=True, slots=True)
class Observation:
    """Everything recorded about one run of one sample.

    memory is carried as the whole measurement block rather than a bare
    integer so an unavailable reading stays distinguishable from a measured
    zero, and so the method travels with the number.
    """

    schema_version: str
    sample_id: str
    run_index: int
    engine_commit: str
    engine_content_sha256: str
    dataset_commit: str
    harness_commit: str
    protocol_version: str
    image_id: str
    signature_bundle_sha256: str
    public_key_sha256: str
    aegis_exit_code: int
    observed_project_outcome: str
    finding_count: int | None
    completeness: str | None
    limitation_count: int | None
    family_coverage: dict[str, Any] | None
    controller_wall_seconds: float
    # Per protocol section 5. The public scan JSON omits phase timings for
    # non-interactive runs, so this is None on the CLI path; it is not a
    # measurement of zero. Populating it needs a performance harness on the
    # direct controller path, which would then owe a parity preflight.
    phase_timings_seconds: dict[str, float] | None
    memory_measurement: dict[str, Any] | None
    analysis_sha256: str | None
    raw_report_sha256: str
    evidence_summary: dict[str, Any] | None
    tool_failure_detail: str | None
