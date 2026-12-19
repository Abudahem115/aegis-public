"""Run Bandit over OWASP BenchmarkPython and print the declared scoring as JSON.

    python -m benchmark.baseline --dataset-root <BenchmarkPython checkout>

The corpus is not vendored; its pinned commit is in
`docs/benchmarks/rq3-owasp-out-of-scope-manifest.json`, and the run refuses a
checkout at any other commit. The output is a development diagnostic.
"""

import argparse
import csv
import json
import shutil
import subprocess
import sys
import time
from importlib.metadata import version
from pathlib import Path
from typing import Any

from .bandit_owasp_scoring import score_bandit_owasp

PINNED_COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"


def main() -> int:
    """Run Bandit once over the test code and print the scored result."""

    parser = argparse.ArgumentParser(prog="python -m benchmark.baseline")
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--raw-output", type=Path, help="also write Bandit's own JSON here")
    arguments = parser.parse_args()
    root = arguments.dataset_root.resolve(strict=True)
    git_executable = shutil.which("git")
    if git_executable is None:
        print("git is required to check the dataset commit", file=sys.stderr)
        return 2
    commit = subprocess.run(  # noqa: S603  # nosec B603
        [git_executable, "-C", str(root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout.strip()
    if commit != PINNED_COMMIT:
        print(f"dataset is at {commit}, not the pinned {PINNED_COMMIT}", file=sys.stderr)
        return 2
    with open(root / "expectedresults-0.1.csv", encoding="utf-8") as handle:
        expected = [
            (name.strip(), category.strip(), real.strip() == "true", int(cwe))
            for name, category, real, cwe, *_ in list(csv.reader(handle))[1:]
        ]
    started = time.perf_counter()
    run = subprocess.run(  # noqa: S603  # nosec B603
        [sys.executable, "-m", "bandit", "-r", str(root / "testcode"), "-f", "json", "-q"],
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - started
    if run.returncode not in (0, 1):
        print(run.stderr, file=sys.stderr)
        return 3
    bandit: dict[str, Any] = json.loads(run.stdout)
    if arguments.raw_output:
        arguments.raw_output.write_text(run.stdout, encoding="utf-8")
    issues: dict[str, list[dict[str, Any]]] = {}
    results: list[dict[str, Any]] = bandit["results"]
    for issue in results:
        issues.setdefault(Path(issue["filename"]).stem, []).append(issue)
    result = {
        "evidence_class": "development_diagnostic",
        "tool": "bandit",
        "tool_version": version("bandit"),
        "dataset_commit": commit,
        "files_scanned": len(bandit["metrics"]) - 1,
        "bandit_errors": len(bandit["errors"]),
        "wall_seconds": round(elapsed, 2),
        **score_bandit_owasp(expected, issues),
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
