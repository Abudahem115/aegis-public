"""Closed constants for the benchmark adjudication workflow."""

from typing import Final

REVIEW_SHEETS: Final[tuple[tuple[str, str], ...]] = (
    (
        "synthetic",
        "docs/benchmarks/adjudication/reviewer-sheet-synthetic.csv",
    ),
    (
        "external",
        "docs/benchmarks/adjudication/reviewer-sheet-external-owasp.csv",
    ),
)

MANIFEST_PATHS: Final[dict[str, str]] = {
    "synthetic": "docs/benchmarks/rq12-adversarial-manifest.json",
    "external": "docs/benchmarks/rq3-owasp-out-of-scope-manifest.json",
}

EXPECTED_REVIEW_COUNTS: Final[dict[str, int]] = {
    "synthetic": 109,
    "external": 73,
}

ADJUDICATION_PACKET_PATH: Final[str] = (
    "docs/benchmarks/adjudication-packet.json"
)

REVIEW_FIELDNAMES: Final[tuple[str, ...]] = (
    "sample_id",
    "cwe_id",
    "taint_source",
    "sinks_present",
    "hunts_failure_mode",
    "proposed_security_ground_truth",
    "proposed_scope_status",
    "expected_aegis_behavior",
    "frozen_profile_citation",
    "security_rationale",
    "scope_rationale",
    "adjudication_status",
    "reviewer",
    "review_date",
    "reviewer_security_ground_truth",
    "reviewer_scope_status",
    "reviewer_expected_behavior",
    "reviewer_notes",
)

SECURITY_GROUND_TRUTHS: Final[frozenset[str]] = frozenset(
    {"vulnerable", "safe"}
)
SCOPE_STATUSES: Final[frozenset[str]] = frozenset(
    {"in_scope", "out_of_scope"}
)
EXPECTED_BEHAVIORS: Final[frozenset[str]] = frozenset(
    {"findings_detected", "no_findings_detected", "inconclusive"}
)
APPROVED: Final[str] = "APPROVED"
MAX_REVIEW_SOURCE_BYTES: Final[int] = 512 * 1024
