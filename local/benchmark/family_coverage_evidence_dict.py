"""Serialize one module's CWE-family coverage accounting and its gaps.

Gap reason codes are the primary abstention signal for benchmark scoring:
they distinguish "this construct was analyzed and found safe" from "this
construct was never modeled", which the public report only exposes as
aggregate counts.
"""

from typing import Any

from core_engine.verifiers.family_coverage import PythonFamilyCoverageResult

from .bounded_evidence_text import bounded_evidence_text
from .constants import MAX_EVIDENCE_GAPS_PER_MODULE
from .project_relative_evidence_path import project_relative_evidence_path
from .source_span_evidence import source_span_evidence
from .target_path_evidence import target_path_evidence


def family_coverage_evidence_dict(
    coverage: PythonFamilyCoverageResult, project_root: str
) -> dict[str, Any]:
    """Return bounded gap accounting with a project-relative module path."""

    gaps = coverage.gaps[:MAX_EVIDENCE_GAPS_PER_MODULE]
    return {
        "result_id": coverage.result_id,
        "profile_id": coverage.profile_id,
        "profile_version": coverage.profile_version,
        "module_id": coverage.module_id,
        "path": project_relative_evidence_path(coverage.path, project_root),
        "source_sha256": coverage.source_sha256,
        "cwe_ids": list(coverage.cwe_ids),
        "gaps": [
            {
                "gap_id": gap.gap_id,
                "cwe_id": gap.cwe_id,
                "module_id": gap.module_id,
                "reason_code": gap.reason_code,
                "sample_span": source_span_evidence(gap.sample_span),
                "sample_target_path": (
                    None
                    if gap.sample_target_path is None
                    else target_path_evidence(gap.sample_target_path)
                ),
                "occurrence_count": gap.occurrence_count,
                "detail": bounded_evidence_text(gap.detail),
            }
            for gap in gaps
        ],
        "gap_count": len(coverage.gaps),
        "gaps_truncated": len(coverage.gaps) > len(gaps),
    }
