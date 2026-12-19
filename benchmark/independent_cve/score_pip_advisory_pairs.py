"""Score AEGis on the adjudicated pip advisory pairs, as pre-registered.

    python -m benchmark.independent_cve.score_pip_advisory_pairs --out <results.json>

The method is fixed in docs/benchmarks/independent/pip-advisory-scoring-preregistration-2026-09-15.md
and this file is committed before it is run. In short:

- Only rows the adjudicator confirmed on both sides (`yes`, `yes`) are samples.
  The before-file is the vulnerable sample, the after-file the safe one.
- Each file is scanned alone, as a one-file project, under the policy that
  carries the family: reviewed policy for CWE-427 and for CWE-798 (whose rule is
  the CWE-259 child), development policy for CWE-772.
- A side counts as reported when a finding of the family's CWE starts inside the
  function the adjudicator named (the last dotted component of the name).
- A tool error is recorded as a failure, never as not reported.
- The sheet's SHA-256 is checked first; a changed sheet is refused.
"""

import argparse
import ast
import csv
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from core_engine.parsers import LanguageId
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.cli.run_project_frontend import run_project_frontend

REPO = Path(__file__).resolve().parents[2]
SHEET = REPO / "docs/benchmarks/independent/pip-advisory-fixes-labeling-sheet-2026-09-15.csv"
SHEET_SHA256 = "376d6780a5a22d79a5ee11ef4f02c228a82c6ff6dd9904d808754428d699b2f4"
DATA = REPO.parent / "aegis-datasets" / "independent-pip-advisories-2026-09-15"
BEFORE = "before_shows_named_weakness_in_one_function (yes/no)"
AFTER = "after_removes_it (yes/no)"
FAMILY = {
    "CWE-427": ("CWE-427", RulePolicy.REVIEWED),
    "CWE-798": ("CWE-259", RulePolicy.REVIEWED),
    "CWE-772": ("CWE-772", RulePolicy.DEVELOPMENT),
}


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmark.independent_cve.score_pip_advisory_pairs")
    parser.add_argument("--out", type=Path, required=True)
    arguments = parser.parse_args()
    if hashlib.sha256(SHEET.read_bytes()).hexdigest() != SHEET_SHA256:
        raise SystemExit("the labelling sheet is not the frozen one; refusing to score")
    with open(SHEET, encoding="utf-8", newline="") as handle:
        rows: list[dict[str, str]] = list(csv.DictReader(handle))
    git = shutil.which("git") or "git"
    engine_commit = subprocess.run(  # noqa: S603  # nosec B603
        [git, "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()

    samples: list[dict[str, Any]] = []
    for number, row in enumerate(rows, start=1):
        if row[BEFORE].strip().lower() != "yes" or row[AFTER].strip().lower() != "yes":
            continue
        family: str = row["queried_cwes"]
        cwe, policy = FAMILY[family]
        sample: dict[str, Any] = {
            "row": number, "ghsa_id": row["ghsa_id"], "family": family, "scored_cwe": cwe,
            "policy": policy.value, "repository": row["repository"], "file": row["file"],
            "function": row["function_name"],
        }
        for side in ("before", "after"):
            path = DATA / row["ghsa_id"] / row["commit"] / side / row["file"]
            sample[side] = _score_side(path, row["function_name"], cwe, policy)
        samples.append(sample)

    summary: dict[str, dict[str, int]] = {}
    for sample in samples:
        cell = summary.setdefault(sample["family"], {"pairs": 0, "tp": 0, "fn": 0, "fp": 0, "tn": 0, "tool_failures": 0})
        cell["pairs"] += 1
        for side, hit, miss in (("before", "tp", "fn"), ("after", "fp", "tn")):
            outcome = sample[side]
            if outcome["error"] is not None:
                cell["tool_failures"] += 1
            elif outcome["reported"]:
                cell[hit] += 1
            else:
                cell[miss] += 1
    arguments.out.write_text(json.dumps({
        "evidence_class": "independent_diagnostic",
        "preregistration": "docs/benchmarks/independent/pip-advisory-scoring-preregistration-2026-09-15.md",
        "sheet_sha256": SHEET_SHA256,
        "engine_commit": engine_commit,
        "summary": summary,
        "samples": samples,
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    for family, cell in sorted(summary.items()):
        print(family, cell)
    return 0


def _score_side(path: Path, function_name: str, cwe: str, policy: RulePolicy) -> dict[str, Any]:
    outcome: dict[str, Any] = {"reported": False, "findings_in_function": [], "findings_elsewhere": 0,
                               "function_found": False, "completeness": None, "error": None}
    wanted = function_name.strip().split(".")[-1]
    try:
        tree = ast.parse(path.read_bytes())
    except (OSError, SyntaxError, ValueError) as error:
        outcome["error"] = f"{type(error).__name__}: {error}"
        return outcome
    spans = [
        (node.lineno, node.end_lineno or node.lineno)
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == wanted
    ]
    outcome["function_found"] = bool(spans)
    with tempfile.TemporaryDirectory() as root:
        project = Path(root) / "project"
        project.mkdir()
        shutil.copy2(path, project / path.name)
        try:
            result = run_project_frontend(str(project), LanguageId.PYTHON, PipelineStage.VERIFICATION, rule_policy=policy).verification_result
        except Exception as error:  # noqa: BLE001 - every tool error is recorded as a failure
            outcome["error"] = f"{type(error).__name__}: {error}"
            return outcome
    if result is None:
        outcome["error"] = "no verification result"
        return outcome
    outcome["completeness"] = result.completeness.value
    local = list(result.verification_result.findings) if result.verification_result is not None else []
    for finding in [*local, *result.findings]:
        if finding.cwe_id != cwe:
            continue
        span = finding.evidence.sink_span
        line = span.start_line + 1
        if any(start <= line <= end for start, end in spans):
            outcome["findings_in_function"].append({"rule_id": finding.rule_id, "line": line})
        else:
            outcome["findings_elsewhere"] += 1
    outcome["reported"] = bool(outcome["findings_in_function"])
    return outcome


if __name__ == "__main__":
    raise SystemExit(main())
