"""Attach controller-captured Git scope without trusting worker claims."""

from typing import Any, cast

from local.cli.constants import CHANGED_ONLY_INCONCLUSIVE_REASON
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .git_change_set import GitChangeSet


def attach_scan_scope_to_report(
    report: dict[str, Any],
    change_set: GitChangeSet | None,
) -> dict[str, Any]:
    """Record full/changed scope and safely downgrade subset-only absence claims."""

    raw_environment = report.get("execution_environment")
    if not isinstance(raw_environment, dict):
        raise SandboxExecutionError("The scan report omitted execution provenance.")
    environment = cast(dict[str, object], raw_environment)
    trusted_environment = dict(environment)
    trusted_report = dict(report)
    if change_set is None:
        trusted_environment["scan_scope"] = {"mode": "full_project"}
        trusted_report["execution_environment"] = trusted_environment
        return trusted_report

    trusted_environment["scan_scope"] = {
        "mode": "changed_worktree",
        "head_commit_sha": change_set.head_commit_sha,
        "changed_path_count": len(change_set.changed_relative_paths),
    }
    raw_coverage = report.get("coverage")
    if not isinstance(raw_coverage, dict):
        raise SandboxExecutionError("The scan report omitted coverage provenance.")
    coverage = dict(cast(dict[str, object], raw_coverage))
    verdict = coverage.get("security_verdict")
    if verdict in {"no_findings_detected", "inconclusive", "findings_detected"}:
        coverage["completeness"] = "partial"
        limitation_count = coverage.get("limitation_count")
        if isinstance(limitation_count, int) and not isinstance(limitation_count, bool):
            coverage["limitation_count"] = limitation_count + 1
        else:
            raise SandboxExecutionError(
                "The scan report omitted a valid limitation count."
            )
    if verdict == "no_findings_detected":
        coverage["security_verdict"] = "inconclusive"
        coverage["reason"] = CHANGED_ONLY_INCONCLUSIVE_REASON
    trusted_report["coverage"] = coverage
    trusted_report["execution_environment"] = trusted_environment
    return trusted_report
