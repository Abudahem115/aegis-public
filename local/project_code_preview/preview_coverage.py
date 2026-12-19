"""Preserve the released boundary while reporting conditional preview findings."""

from typing import Any

from core_engine.parsers.limits import MAX_PROJECT_SOURCE_BYTES, MAX_PROJECT_SOURCES
from core_engine.verifiers.family_coverage.constants import (
    MAX_FAMILY_COVERAGE_GAPS_PER_MODULE,
    PYTHON_312_FAMILY_COVERAGE_PROFILE_ID,
    PYTHON_312_FAMILY_COVERAGE_PROFILE_VERSION,
)
from core_engine.verifiers.project_verification import (
    PROJECT_VERIFICATION_SCHEMA_VERSION,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.cli_development_rule_policy_lock import (
    CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID,
)
from local.cli.constants import (
    SECURITY_VERDICT_FINDINGS_PRESENT_REASON,
    SECURITY_VERDICT_INCONCLUSIVE_REASON,
    SECURITY_VERDICT_NO_FINDINGS_REASON,
)
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .constants import PROJECT_CODE_PREVIEW_LIMITATION
from .preview_digest import preview_digest
from .preview_integer import preview_integer
from .preview_object import preview_object

# The families the development policy covers, read from that policy rather than
# written here. A literal list went stale the moment the policy gained families
# on another branch, and the preview then rejected every report as malformed.
_DEVELOPMENT_POLICY_CONFIG = cli_development_project_verification_config()
_DEVELOPMENT_POLICY_CWE_IDS = sorted(
    {
        rule.cwe_id
        for rule in (
            *_DEVELOPMENT_POLICY_CONFIG.interprocedural_rules,
            *_DEVELOPMENT_POLICY_CONFIG.intraprocedural_rules,
        )
    }
)


def preview_coverage(
    report: dict[str, Any], experimental_count: int, modules: int
) -> None:
    keys = {
        "completed_through",
        "security_verdict",
        "reason",
        "finding_count",
        "completeness",
        "execution_status",
        "limitation_count",
        "family_coverage",
        "rule_policy",
        "verification_config_id",
    }
    legacy = preview_object(report["selected_policy_coverage"], keys)
    combined = preview_object(report["coverage"], keys)
    legacy_count = preview_integer(legacy["finding_count"], MAX_PROJECT_SOURCE_BYTES)
    limitation_count = preview_integer(
        legacy["limitation_count"], MAX_PROJECT_SOURCE_BYTES
    )
    family = preview_object(
        legacy["family_coverage"],
        {
            "project_verification_schema_version",
            "project_verification_result_id",
            "profile_id",
            "profile_version",
            "cwe_ids",
            "module_results",
            "gap_groups",
            "gap_occurrences",
        },
    )
    preview_digest(family["project_verification_result_id"])
    groups = preview_integer(
        family["gap_groups"], MAX_PROJECT_SOURCES * MAX_FAMILY_COVERAGE_GAPS_PER_MODULE
    )
    occurrences = preview_integer(family["gap_occurrences"], MAX_PROJECT_SOURCE_BYTES)
    if (
        family["project_verification_schema_version"]
        != PROJECT_VERIFICATION_SCHEMA_VERSION
        or family["profile_id"] != PYTHON_312_FAMILY_COVERAGE_PROFILE_ID
        or family["profile_version"] != PYTHON_312_FAMILY_COVERAGE_PROFILE_VERSION
        or family["cwe_ids"] != _DEVELOPMENT_POLICY_CWE_IDS
        or preview_integer(family["module_results"], MAX_PROJECT_SOURCES, 1) != modules
        or (groups == 0) != (occurrences == 0)
        or occurrences < groups
        or legacy["completed_through"] != "verification"
        or legacy["completeness"] not in ("complete", "partial")
        or legacy["execution_status"] not in ("complete", "partial")
        or legacy["rule_policy"] != "development"
        or legacy["verification_config_id"]
        != CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID
        or (legacy["completeness"] == "complete" and (limitation_count or groups))
    ):
        raise SandboxExecutionError(
            "Project-code preview selected-policy coverage is malformed."
        )
    if legacy_count:
        expected_status, expected_reason = (
            "findings_detected",
            SECURITY_VERDICT_FINDINGS_PRESENT_REASON,
        )
    elif legacy["completeness"] == "partial":
        expected_status, expected_reason = (
            "inconclusive",
            SECURITY_VERDICT_INCONCLUSIVE_REASON,
        )
    else:
        expected_status, expected_reason = (
            "no_findings_detected",
            SECURITY_VERDICT_NO_FINDINGS_REASON,
        )
    if (
        legacy["security_verdict"] != expected_status
        or legacy["reason"] != expected_reason
    ):
        raise SandboxExecutionError(
            "Project-code preview selected-policy verdict contradicts its coverage."
        )
    total = legacy_count + experimental_count
    preview_integer(combined["finding_count"], MAX_PROJECT_SOURCE_BYTES)
    preview_integer(combined["limitation_count"], MAX_PROJECT_SOURCE_BYTES)
    expected = dict(legacy)
    expected.update(
        {
            "finding_count": total,
            "security_verdict": "findings_detected" if total else "inconclusive",
            "completeness": "partial",
            "limitation_count": limitation_count + 1,
            "reason": PROJECT_CODE_PREVIEW_LIMITATION,
        }
    )
    if combined != expected:
        raise SandboxExecutionError(
            "Project-code preview combined coverage lost its conditional boundary."
        )
