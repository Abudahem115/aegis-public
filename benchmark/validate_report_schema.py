"""Validate that a scan report matches the frozen public schema.

A malformed report must fail loudly rather than flow into an observation and
be scored as a security answer. This checks shape only; it never inspects the
verdict, so it cannot influence what an experiment concludes.
"""

from typing import Any, cast

EXPECTED_REPORT_SCHEMA = "aegis.cli.frontend-report.v5"
EXPECTED_EVIDENCE_SCHEMA = "aegis.benchmark-evidence.v1"
EXPECTED_MEMORY_SCHEMA = "aegis.memory-measurement/1.0.0"
EXPECTED_MEMORY_METHOD = "cgroup_v2_memory_peak_exact"
_EXPECTED_EXIT_CODE = {
    "findings_detected": 1,
    "no_findings_detected": 0,
    "inconclusive": 6,
}
_EXPECTED_COMPLETENESS = {
    "findings_detected": {"complete", "partial"},
    "no_findings_detected": {"complete"},
    "inconclusive": {"partial"},
}
_REQUIRED_COVERAGE = (
    "security_verdict",
    "finding_count",
    "completeness",
    "limitation_count",
)


class ReportSchemaError(Exception):
    """Raised when a report does not match the frozen public schema."""


def validate_report_schema(
    report: dict[str, Any], *, require_evidence: bool = True,
    exit_code: int | None = None,
) -> None:
    """Raise ReportSchemaError for structural or cross-field contradictions."""

    problems: list[str] = []
    if report.get("schema_version") != EXPECTED_REPORT_SCHEMA:
        problems.append(
            f"schema_version is {report.get('schema_version')!r}, expected "
            f"{EXPECTED_REPORT_SCHEMA!r}"
        )
    raw_coverage = report.get("coverage")
    if not isinstance(raw_coverage, dict):
        problems.append("coverage block is missing or not an object")
    else:
        coverage = cast("dict[str, Any]", raw_coverage)
        for field in _REQUIRED_COVERAGE:
            if field not in coverage:
                problems.append(f"coverage.{field} is missing")
        problems.extend(_coverage_problems(coverage, exit_code))
    raw_environment = report.get("execution_environment")
    if not isinstance(raw_environment, dict):
        problems.append("execution_environment is missing or not an object")
    else:
        environment = cast("dict[str, Any]", raw_environment)
        problems.extend(_memory_problems(environment))
        if environment.get("isolation") != "docker_container":
            problems.append(
                f"isolation is {environment.get('isolation')!r}, expected a "
                "container run"
            )
        if environment.get("image_signature_verification") != "cosign_v3_bundle":
            problems.append(
                "image_signature_verification is "
                f"{environment.get('image_signature_verification')!r}, "
                "expected cosign_v3_bundle"
            )
    if require_evidence:
        raw_evidence = report.get("benchmark_evidence")
        if not isinstance(raw_evidence, dict):
            problems.append("benchmark_evidence block is missing")
        else:
            evidence = cast("dict[str, Any]", raw_evidence)
            if evidence.get("schema_version") != EXPECTED_EVIDENCE_SCHEMA:
                problems.append(
                    "benchmark_evidence.schema_version is "
                    f"{evidence.get('schema_version')!r}"
                )
    if problems:
        raise ReportSchemaError(
            "The scan report did not match the frozen schema: "
            + "; ".join(problems)
        )


def _coverage_problems(
    coverage: dict[str, Any], exit_code: int | None
) -> list[str]:
    """Return type, range, verdict, and exit-code contradictions."""

    found: list[str] = []
    verdict = coverage.get("security_verdict")
    finding_count = coverage.get("finding_count")
    completeness = coverage.get("completeness")
    limitation_count = coverage.get("limitation_count")

    if verdict not in _EXPECTED_EXIT_CODE:
        found.append(f"coverage.security_verdict is invalid: {verdict!r}")
    for name, value in (
        ("finding_count", finding_count),
        ("limitation_count", limitation_count),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            found.append(f"coverage.{name} must be a non-negative integer")
    if completeness not in {"complete", "partial"}:
        found.append(
            "coverage.completeness must be 'complete' or 'partial'"
        )

    if verdict in _EXPECTED_COMPLETENESS and (
        completeness not in _EXPECTED_COMPLETENESS[verdict]
    ):
        found.append(
            f"coverage.{verdict} contradicts completeness={completeness!r}"
        )
    if (
        verdict == "findings_detected"
        and isinstance(finding_count, int)
        and not isinstance(finding_count, bool)
        and finding_count <= 0
    ):
        found.append("findings_detected requires finding_count greater than zero")
    if (
        verdict in {"no_findings_detected", "inconclusive"}
        and isinstance(finding_count, int)
        and not isinstance(finding_count, bool)
        and finding_count != 0
    ):
        found.append(f"{verdict} requires finding_count equal to zero")
    if exit_code is not None:
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            found.append("exit_code must be an integer")
        elif verdict in _EXPECTED_EXIT_CODE and exit_code != _EXPECTED_EXIT_CODE[verdict]:
            found.append(
                f"exit_code {exit_code} contradicts security_verdict {verdict!r}"
            )
    return found


def _memory_problems(environment: dict[str, Any]) -> list[str]:
    """Return problems with the memory measurement block."""

    raw_measurement = environment.get("memory_measurement")
    if not isinstance(raw_measurement, dict):
        return ["execution_environment.memory_measurement is missing"]
    measurement = cast("dict[str, Any]", raw_measurement)
    found: list[str] = []
    if measurement.get("schema_version") != EXPECTED_MEMORY_SCHEMA:
        found.append(
            f"memory_measurement.schema_version is "
            f"{measurement.get('schema_version')!r}"
        )
    if measurement.get("sampled") is not False:
        found.append("memory_measurement.sampled must be false")
    if measurement.get("method") != EXPECTED_MEMORY_METHOD:
        found.append(
            f"memory_measurement.method must be {EXPECTED_MEMORY_METHOD}"
        )
    peak = measurement.get("peak_memory_bytes")
    if peak is not None and (not isinstance(peak, int) or isinstance(peak, bool)):
        found.append("memory_measurement.peak_memory_bytes must be an integer or null")
    elif isinstance(peak, int) and peak < 0:
        found.append("memory_measurement.peak_memory_bytes cannot be negative")
    return found
