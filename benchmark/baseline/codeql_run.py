"""Run CodeQL over OWASP BenchmarkPython and print the declared scoring as JSON.

    python -m benchmark.baseline.codeql_run --dataset-root <checkout> \
        --codeql <path to codeql executable> --work-dir <scratch directory>

The corpus commit and the CodeQL version are both checked, and the run refuses
anything else. The output is a development diagnostic.
"""

import argparse
import csv
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .codeql_owasp_scoring import score_codeql_owasp

PINNED_COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
PINNED_CODEQL_VERSION = "2.27.0"
QUERY_SUITE = "codeql/python-queries:codeql-suites/python-security-extended.qls"


def main() -> int:
    """Create one database, analyze it once, and print the scored result."""

    parser = argparse.ArgumentParser(prog="python -m benchmark.baseline.codeql_run")
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--codeql", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    arguments = parser.parse_args()
    root = arguments.dataset_root.resolve(strict=True)
    codeql = str(arguments.codeql.resolve(strict=True))
    git_executable = shutil.which("git")
    if git_executable is None:
        print("git is required to check the dataset commit", file=sys.stderr)
        return 2
    commit = subprocess.run(  # noqa: S603  # nosec B603
        [git_executable, "-C", str(root), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True, timeout=60,
    ).stdout.strip()
    if commit != PINNED_COMMIT:
        print(f"dataset is at {commit}, not the pinned {PINNED_COMMIT}", file=sys.stderr)
        return 2
    version_info = json.loads(subprocess.run(  # noqa: S603  # nosec B603
        [codeql, "version", "--format=json"], capture_output=True, text=True, check=True, timeout=120,
    ).stdout)
    if version_info.get("version") != PINNED_CODEQL_VERSION:
        print(f"CodeQL is {version_info.get('version')}, not {PINNED_CODEQL_VERSION}", file=sys.stderr)
        return 2
    with open(root / "expectedresults-0.1.csv", encoding="utf-8") as handle:
        expected = [
            (name.strip(), category.strip(), real.strip() == "true", int(cwe))
            for name, category, real, cwe, *_ in list(csv.reader(handle))[1:]
        ]
    work = arguments.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    database = work / "owasp-python-db"
    sarif_path = work / "codeql-owasp.sarif"
    started = time.perf_counter()
    subprocess.run(  # noqa: S603  # nosec B603
        [codeql, "database", "create", str(database), "--language=python",
         f"--source-root={root}", "--overwrite"],
        check=True,
        stdout=sys.stderr,
    )
    created = time.perf_counter()
    subprocess.run(  # noqa: S603  # nosec B603
        [codeql, "database", "analyze", str(database), QUERY_SUITE,
         "--format=sarif-latest", f"--output={sarif_path}", "--download"],
        check=True,
        stdout=sys.stderr,
    )
    analyzed = time.perf_counter()
    sarif: dict[str, Any] = json.loads(sarif_path.read_text(encoding="utf-8"))
    results_by_sample: dict[str, list[dict[str, Any]]] = {}
    result_count = 0
    for run in sarif["runs"]:
        rules: dict[str, list[str]] = {}
        default_levels: dict[str, str] = {}
        for component in [run["tool"]["driver"], *run["tool"].get("extensions", [])]:
            for rule in component.get("rules", []):
                rules[rule["id"]] = list(rule.get("properties", {}).get("tags", []))
                default_levels[rule["id"]] = rule.get("defaultConfiguration", {}).get("level", "warning")
        for result in run.get("results", []):
            result_count += 1
            uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            if "/testcode/" not in "/" + uri:
                continue
            results_by_sample.setdefault(Path(uri).stem, []).append({
                "rule_id": result["ruleId"],
                # CodeQL writes the level on the rule, not on each result. Reading
                # only the result made every level "warning" and the declared
                # error-only floor empty; fixed after the first run, disclosed in
                # docs/benchmarks/codeql-owasp-baseline-2026-09-13.md.
                "level": result.get("level") or default_levels.get(result["ruleId"], "warning"),
                "tags": rules.get(result["ruleId"], []),
            })
    report = {
        "evidence_class": "development_diagnostic",
        "tool": "codeql",
        "tool_version": version_info.get("version"),
        "query_suite": QUERY_SUITE,
        "dataset_commit": commit,
        "results_total": result_count,
        "results_in_testcode": sum(len(value) for value in results_by_sample.values()),
        "database_seconds": round(created - started, 2),
        "analyze_seconds": round(analyzed - created, 2),
        "sarif_path": str(sarif_path),
        **score_codeql_owasp(expected, results_by_sample),
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
