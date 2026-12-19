"""Adapt one FrontendResult to the opt-in benchmark evidence block.

Public scan JSON (schema v5) summarizes ProjectVerificationResult into
aggregate counts. This exposes the exact per-candidate solver decisions,
findings, and family-coverage gaps instead, for benchmark attribution (see
docs/benchmarks/benchmark-protocol-v1.md). Never part of default output.

The serialization itself lives in local.benchmark, which allow-lists every
emitted field by hand; this module only supplies the project root needed to
keep emitted paths project-relative.
"""

from typing import Any

from local.benchmark import project_verification_benchmark_evidence

from .frontend_result import FrontendResult


def frontend_result_to_benchmark_evidence_dict(
    result: FrontendResult,
) -> dict[str, Any] | None:
    """Return the evidence block, or None when no verification result exists."""

    verification = result.verification_result
    if verification is None:
        return None
    return project_verification_benchmark_evidence(verification, result.project_root)
