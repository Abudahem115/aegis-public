"""Build one Observation from a completed scan, or from its failure."""

import hashlib
from typing import Any, cast

from .canonical_json_sha256 import canonical_json_sha256
from .constants import OBSERVATION_SCHEMA_VERSION
from .observation import Observation, RunContext
from .outcome import ObservedOutcome
from .semantic_projection import semantic_projection


def build_observation(
    sample_id: str,
    run_index: int,
    context: RunContext,
    *,
    exit_code: int,
    raw_stdout: str,
    report: dict[str, Any] | None,
    wall_seconds: float,
    failure_detail: str | None = None,
) -> Observation:
    """Return the observation, recording a failed run as a tool failure.

    A run that produced no usable report is never scored as an abstention:
    it is a tool failure, counted separately, so a broken execution cannot
    flatter the abstention rate.
    """

    raw_digest = hashlib.sha256(raw_stdout.encode("utf-8")).hexdigest()
    if report is None:
        return Observation(
            schema_version=OBSERVATION_SCHEMA_VERSION,
            sample_id=sample_id,
            run_index=run_index,
            engine_commit=context.engine_commit,
            engine_content_sha256=context.engine_content_sha256,
            dataset_commit=context.dataset_commit,
            harness_commit=context.harness_commit,
            protocol_version=context.protocol_version,
            image_id=context.image_id,
            signature_bundle_sha256=context.signature_bundle_sha256,
            public_key_sha256=context.public_key_sha256,
            aegis_exit_code=exit_code,
            observed_project_outcome=ObservedOutcome.TOOL_FAILURE.value,
            finding_count=None,
            completeness=None,
            limitation_count=None,
            family_coverage=None,
            controller_wall_seconds=wall_seconds,
            phase_timings_seconds=None,
            memory_measurement=None,
            analysis_sha256=None,
            raw_report_sha256=raw_digest,
            evidence_summary=None,
            tool_failure_detail=failure_detail or "No usable report was produced.",
        )
    coverage = cast("dict[str, Any]", report.get("coverage") or {})
    environment = cast("dict[str, Any]", report.get("execution_environment") or {})
    return Observation(
        schema_version=OBSERVATION_SCHEMA_VERSION,
        sample_id=sample_id,
        run_index=run_index,
        engine_commit=context.engine_commit,
        engine_content_sha256=context.engine_content_sha256,
        dataset_commit=context.dataset_commit,
        harness_commit=context.harness_commit,
        protocol_version=context.protocol_version,
        image_id=context.image_id,
        signature_bundle_sha256=context.signature_bundle_sha256,
        public_key_sha256=context.public_key_sha256,
        aegis_exit_code=exit_code,
        # The authoritative outcome is the verdict, not the exit code, which
        # also covers non-verification statuses.
        observed_project_outcome=str(coverage.get("security_verdict")),
        finding_count=coverage.get("finding_count"),
        completeness=coverage.get("completeness"),
        limitation_count=coverage.get("limitation_count"),
        family_coverage=coverage.get("family_coverage"),
        controller_wall_seconds=wall_seconds,
        phase_timings_seconds=_phase_timings(report),
        memory_measurement=environment.get("memory_measurement"),
        analysis_sha256=canonical_json_sha256(semantic_projection(report)),
        raw_report_sha256=raw_digest,
        evidence_summary=_evidence_summary(report),
        tool_failure_detail=None,
    )


def _evidence_summary(report: dict[str, Any]) -> dict[str, Any] | None:
    """Extract bounded attribution facts when the evidence block is present."""

    raw_evidence = report.get("benchmark_evidence")
    if not isinstance(raw_evidence, dict):
        return None
    evidence = cast("dict[str, Any]", raw_evidence)
    findings = cast("list[dict[str, Any]]", evidence.get("findings") or [])
    evaluations = cast(
        "list[dict[str, Any]]", evidence.get("candidate_evaluations") or []
    )
    coverage_results = cast(
        "list[dict[str, Any]]", evidence.get("family_coverage_results") or []
    )
    solver_results: list[str] = []
    for evaluation in evaluations:
        violation = cast(
            "dict[str, Any]", evaluation.get("violation_evaluation") or {}
        )
        solver_results.append(str(violation.get("solver_result")))
    reason_codes: set[str] = set()
    for result in coverage_results:
        for gap in cast("list[dict[str, Any]]", result.get("gaps") or []):
            reason_codes.add(str(gap.get("reason_code")))
    return {
        "finding_ids": [str(f.get("finding_id")) for f in findings],
        "finding_cwe_ids": sorted({str(f.get("cwe_id")) for f in findings}),
        "finding_rule_ids": sorted({str(f.get("rule_id")) for f in findings}),
        "candidate_solver_results": solver_results,
        "coverage_gap_reason_codes": sorted(reason_codes),
    }


def _phase_timings(report: dict[str, Any]) -> dict[str, float] | None:
    """Return per-phase seconds when present, never a fabricated zero."""

    raw = report.get("phase_timings_seconds")
    if not isinstance(raw, dict):
        return None
    timings = cast("dict[str, Any]", raw)
    return {
        str(name): float(value)
        for name, value in timings.items()
        if isinstance(value, (int, float)) and not isinstance(value, bool)
    }
