"""Turn one AEGis JSON report into a CI pass/fail with the same gate rules.

    python -m local.cli scan <path> --format json > aegis-report.json
    python -m central.ci_gate aegis-report.json --head-sha "$GITHUB_SHA"

The CLI's own exit code maps `not_available` to success, which is right for a
command-line tool and wrong for a merge gate. This entry point reuses
`decide_merge_gate`, so a CI job passes only on a complete, current report
with no findings. CI has no human approval or patch qualification to offer, so
a report with findings always fails here, and the reason codes say why.

The job becoming a *required* check is a branch-protection setting on GitHub,
not something a workflow can grant itself.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, cast

from .decide_merge_gate import decide_merge_gate
from .gate_evidence import ScanRecord


def main(argv: list[str] | None = None) -> int:
    """Return 0 when the gate opens, 1 when it does not, 2 on usage errors."""

    parser = argparse.ArgumentParser(prog="python -m central.ci_gate")
    parser.add_argument("report", type=Path)
    parser.add_argument("--head-sha", required=True)
    arguments = parser.parse_args(argv)
    try:
        loaded: Any = json.loads(arguments.report.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        loaded = None
    report = cast("dict[str, Any]", loaded) if isinstance(loaded, dict) else None
    decision = decide_merge_gate(
        current_head_sha=arguments.head_sha,
        scan=ScanRecord(head_sha=arguments.head_sha, report=report),
        approvals=(),
        authorized_approvers=frozenset(),
        qualifications=(),
        required_checks={},
        required_check_names=(),
    )
    if decision.allowed:
        print(f"AEGis gate: open for {arguments.head_sha}")
        return 0
    print(f"AEGis gate: closed for {arguments.head_sha}: {', '.join(decision.reasons)}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
