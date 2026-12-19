"""v4 CLI report with immutable CWE-family coverage provenance."""

from typing import Any

from .constants import CLI_REPORT_SCHEMA_VERSION_V4
from .frontend_result import FrontendResult
from .frontend_result_to_dict_v3 import frontend_result_to_dict_v3
from .security_verdict import SecurityVerdict


def frontend_result_to_dict_v4(
    result: FrontendResult,
    command: str,
    detail_limit: int,
    verdict: SecurityVerdict,
) -> dict[str, Any]:
    """Add bounded family-accounting provenance without exposing source text."""

    report = frontend_result_to_dict_v3(result, command, detail_limit, verdict)
    report["schema_version"] = CLI_REPORT_SCHEMA_VERSION_V4
    verification = result.verification_result
    if verification is None:
        report["coverage"]["family_coverage"] = None
        return report
    coverage_results = verification.family_coverage_results
    first = coverage_results[0]
    report["coverage"]["family_coverage"] = {
        "project_verification_schema_version": verification.result_schema_version,
        "project_verification_result_id": verification.result_id,
        "profile_id": first.profile_id,
        "profile_version": first.profile_version,
        "cwe_ids": sorted(
            {cwe_id for value in coverage_results for cwe_id in value.cwe_ids}
        ),
        "module_results": len(coverage_results),
        "gap_groups": sum(len(value.gaps) for value in coverage_results),
        "gap_occurrences": sum(
            gap.occurrence_count
            for value in coverage_results
            for gap in value.gaps
        ),
    }
    return report
