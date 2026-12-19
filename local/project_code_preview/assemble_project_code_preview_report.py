"""Assemble the raw worker projection without decorating controller facts."""

from typing import Any

from .constants import (
    PROJECT_CODE_PREVIEW_LIMITATION,
    PROJECT_CODE_PREVIEW_WORKER_REPORT_SCHEMA,
)
from .project_code_preview_build import ProjectCodePreviewBuild
from .project_code_result_to_dict import project_code_result_to_dict


def assemble_project_code_preview_report(
    report: dict[str, Any], build: ProjectCodePreviewBuild
) -> dict[str, Any]:
    """Combine selected-policy and conditional results deterministically."""

    result = build.result
    projection = project_code_result_to_dict(result, build.module_paths)
    combined = dict(report)
    selected_coverage = dict(report["coverage"])
    coverage = dict(selected_coverage)
    count = selected_coverage["finding_count"] + len(result.findings)
    coverage.update(
        {
            "finding_count": count,
            "security_verdict": "findings_detected" if count else "inconclusive",
            "completeness": "partial",
            "limitation_count": selected_coverage["limitation_count"] + 1,
            "reason": PROJECT_CODE_PREVIEW_LIMITATION,
        }
    )
    combined["schema_version"] = PROJECT_CODE_PREVIEW_WORKER_REPORT_SCHEMA
    combined["selected_policy_coverage"] = selected_coverage
    combined["coverage"] = coverage
    combined["experimental_project_code"] = projection
    return combined
