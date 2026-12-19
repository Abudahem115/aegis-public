"""Render the pull request comment for one scanned head revision.

The comment names the exact commit it describes, repeats the engine's own
careful wording (findings are rule output, not confirmed exploitability), and
says plainly that a comment is not enforcement.
"""

from typing import Any, cast

from .gate_evidence import GateDecision


def render_pull_request_comment(
    head_sha: str,
    report: dict[str, Any] | None,
    decision: GateDecision,
) -> str:
    """Return Markdown for the comment body."""

    lines = [f"### AEGis scan of `{head_sha[:12]}`", ""]
    raw = report.get("coverage") if report is not None else None
    coverage = cast("dict[str, Any] | None", raw if isinstance(raw, dict) else None)
    if coverage is None:
        lines.append("No usable AEGis report was produced for this revision.")
    else:
        lines.extend(
            [
                "| Field | Value |",
                "|---|---|",
                f"| Verdict | `{coverage.get('security_verdict')}` |",
                f"| Findings | {coverage.get('finding_count')} |",
                f"| Completeness | `{coverage.get('completeness')}` |",
                f"| Limitations | {coverage.get('limitation_count')} |",
                f"| Rule policy | `{coverage.get('rule_policy')}` |",
            ]
        )
        reason = coverage.get("reason")
        if isinstance(reason, str):
            lines.extend(["", f"> {reason}"])
    lines.append("")
    if decision.allowed:
        lines.append("**Merge gate:** open for this exact revision.")
    else:
        lines.append("**Merge gate:** closed: " + ", ".join(f"`{value}`" for value in decision.reasons))
    lines.extend(
        [
            "",
            "_This comment is a report. Merges are blocked only if the repository's branch "
            "protection marks the AEGis check as required._",
        ]
    )
    return "\n".join(lines) + "\n"
