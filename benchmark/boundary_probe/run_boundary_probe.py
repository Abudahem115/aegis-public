"""Run the boundary probes and report which boundary a build actually crosses.

DEVELOPMENT DIAGNOSTIC, NOT BENCHMARK EVIDENCE. Nothing here is adjudicated,
nothing is scored, and no result from it may enter an RQ metric. It answers
one question for a developer: given a build, which of the four shapes does it
prove?

Each case is materialised into a fresh temporary directory and scanned; no
sample is executed.
"""

import io
import json
import tempfile
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

from .boundary_cases import BOUNDARY_CASES, BoundaryCase

ScanInvoker = Callable[[list[str]], int]


def _default_invoker(arguments: list[str]) -> int:
    from local.cli.main import main

    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        return int(main(arguments))


def _materialize(case: BoundaryCase, root: Path) -> Path:
    target = root / case.case_id
    for relative, content in case.files:
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
    return target


def _outcome(exit_code: int) -> str:
    # The CLI's exit codes: 1 findings, 6 inconclusive, 0 clean.
    return {
        0: "no_findings_detected",
        1: "findings_detected",
        6: "inconclusive",
    }.get(exit_code, f"error_exit_{exit_code}")


def run_boundary_probe(
    *, invoke_scan: ScanInvoker = _default_invoker
) -> dict[str, Any]:
    """Return each case's observed outcome and whether it moved."""

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        for case in BOUNDARY_CASES:
            target = _materialize(case, root)
            exit_code = invoke_scan(
                ["scan", str(target), "--isolation", "process"]
            )
            observed = _outcome(exit_code)
            results.append(
                {
                    "case_id": case.case_id,
                    "source_binding": case.source_binding,
                    "call_boundary": case.call_boundary,
                    "baseline_outcome": case.baseline_outcome,
                    "observed_outcome": observed,
                    "moved": (
                        case.baseline_outcome != "unmeasured"
                        and observed != case.baseline_outcome
                    ),
                    "note": case.note,
                }
            )

    control = next(
        item for item in results if item["case_id"] == "module-source-same-file"
    )
    regressed = control["observed_outcome"] != "findings_detected"
    newly_proven = [
        item["case_id"]
        for item in results
        if item["observed_outcome"] == "findings_detected"
        and item["baseline_outcome"] == "inconclusive"
    ]
    return {
        "purpose": (
            "Development diagnostic. Not benchmark evidence, not adjudicated, "
            "and never scored into an RQ result."
        ),
        "control_regressed": regressed,
        "newly_proven": newly_proven,
        "cases": results,
        "reading": _reading(regressed, newly_proven),
    }


def _reading(regressed: bool, newly_proven: list[str]) -> str:
    if regressed:
        return (
            "The control stopped detecting. Whatever else changed, this build "
            "lost the one shape the frozen engine proves."
        )
    if not newly_proven:
        return "No boundary moved; the build proves the same shapes as before."
    return (
        f"{len(newly_proven)} boundary case(s) newly proven: "
        f"{', '.join(newly_proven)}. Confirm against the frozen corpus before "
        "claiming any detection improvement; this probe is a diagnostic, not "
        "a measurement."
    )


def main() -> int:
    """Print the probe result as JSON."""

    print(json.dumps(run_boundary_probe(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
