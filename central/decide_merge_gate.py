"""Decide the merge gate from all evidence at once, failing closed.

Appendix ก.5 lists the cases that must never open the gate. Each is one reason
code here, and the gate opens only when the list of reasons is empty:

| ก.5 case | reason |
|---|---|
| invalid or forged signature | never reaches this function (`handle_webhook` rejects it first) |
| payload changed after signing | same |
| report missing, incomplete or malformed | `report_missing`, `report_malformed`, `report_incomplete` |
| result from an older source revision | `report_stale_revision` |
| approval from an unauthorized identity | `approval_unauthorized_identity` |
| qualification failed or incomplete | `qualification_failed`, `qualification_missing` |
| source changed after qualification | `qualification_stale_revision`, `approval_stale_revision` |
| required check that cannot be confirmed | `required_check_unconfirmed` |

There is no path on which a single boolean decides. With no findings, the gate
still needs a complete, current report and every required check confirmed.
With findings, it additionally needs an authorized approval of this exact
revision and all three qualifications passed on this exact revision.
"""

from typing import Any, cast

from .gate_evidence import (
    QUALIFICATION_KINDS,
    Approval,
    GateDecision,
    Qualification,
    ScanRecord,
)

_VERDICTS = frozenset({"findings_detected", "no_findings_detected", "inconclusive", "not_available"})


def decide_merge_gate(
    current_head_sha: str,
    scan: ScanRecord | None,
    approvals: tuple[Approval, ...],
    authorized_approvers: frozenset[str],
    qualifications: tuple[Qualification, ...],
    required_checks: dict[str, str],
    required_check_names: tuple[str, ...],
) -> GateDecision:
    """Return the decision and every reason it is not allowed."""

    reasons: list[str] = []
    verdict = _report_verdict(scan, current_head_sha, reasons)
    if verdict == "findings_detected":
        _require_approval(current_head_sha, approvals, authorized_approvers, reasons)
        _require_qualifications(current_head_sha, qualifications, reasons)
    elif verdict is not None and verdict != "no_findings_detected":
        reasons.append("report_not_conclusive")
    for name in required_check_names:
        if required_checks.get(name) != "success":
            reasons.append("required_check_unconfirmed")
            break
    if not current_head_sha:
        reasons.append("head_revision_unknown")
    unique = tuple(dict.fromkeys(reasons))
    return GateDecision(allowed=not unique, reasons=unique)


def _report_verdict(scan: ScanRecord | None, head: str, reasons: list[str]) -> str | None:
    if scan is None or scan.report is None:
        reasons.append("report_missing")
        return None
    report = scan.report
    raw = report.get("coverage")
    coverage = cast("dict[str, Any] | None", raw if isinstance(raw, dict) else None)
    if (
        coverage is None
        or not isinstance(report.get("schema_version"), str)
        or coverage.get("security_verdict") not in _VERDICTS
        or not isinstance(coverage.get("finding_count"), int)
    ):
        reasons.append("report_malformed")
        return None
    if coverage.get("completeness") != "complete" or coverage.get("execution_status") != "complete":
        reasons.append("report_incomplete")
    if scan.head_sha != head:
        reasons.append("report_stale_revision")
    verdict = str(coverage["security_verdict"])
    if verdict == "no_findings_detected" and coverage["finding_count"] != 0:
        reasons.append("report_malformed")
    return verdict


def _require_approval(
    head: str,
    approvals: tuple[Approval, ...],
    authorized: frozenset[str],
    reasons: list[str],
) -> None:
    granted = [value for value in approvals if value.approved]
    if not granted:
        reasons.append("approval_missing")
        return
    if not any(value.identity in authorized for value in granted):
        reasons.append("approval_unauthorized_identity")
        return
    if not any(value.identity in authorized and value.approved_sha == head for value in granted):
        reasons.append("approval_stale_revision")


def _require_qualifications(
    head: str,
    qualifications: tuple[Qualification, ...],
    reasons: list[str],
) -> None:
    for kind in QUALIFICATION_KINDS:
        matching = [value for value in qualifications if value.kind == kind]
        if not matching:
            reasons.append("qualification_missing")
            continue
        latest = matching[-1]
        if latest.status != "passed":
            reasons.append("qualification_failed")
        if latest.source_sha != head:
            reasons.append("qualification_stale_revision")
