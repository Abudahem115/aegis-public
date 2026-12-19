"""Show one row of the labelling sheet to a human adjudicator.

    python -m benchmark.independent_cve.show_labeling_pair <row> [--no-diff]

Prints the advisory the row belongs to and the two file paths, then opens the
before/after pair side by side in VS Code (`code --diff`). It writes nothing and
does not import AEGis: the decision on the sheet is the adjudicator's alone.
"""

import argparse
import csv
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
SHEET = REPO / "docs/benchmarks/independent/pip-advisory-fixes-labeling-sheet-2026-09-15.csv"
MANIFEST = REPO / "docs/benchmarks/independent/pip-advisory-fixes-manifest-2026-09-15.json"
DATA = REPO.parent / "aegis-datasets" / "independent-pip-advisories-2026-09-15"


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmark.independent_cve.show_labeling_pair")
    parser.add_argument("row", type=int, help="1-based row number, not counting the header")
    parser.add_argument("--no-diff", action="store_true")
    arguments = parser.parse_args()
    with open(SHEET, encoding="utf-8", newline="") as handle:
        rows: list[dict[str, str]] = list(csv.DictReader(handle))
    if not 1 <= arguments.row <= len(rows):
        print(f"row must be between 1 and {len(rows)}", file=sys.stderr)
        return 2
    index: int = arguments.row
    row: dict[str, str] = rows[index - 1]
    manifest: dict[str, Any] = json.loads(MANIFEST.read_text(encoding="utf-8"))
    advisory = next(item for item in manifest["advisories"] if item["ghsa_id"] == row["ghsa_id"])
    commit = next(c for c in advisory["fix_commits"] if c.get("sha", "").startswith(row["commit"]))
    pair: Path = DATA / str(row["ghsa_id"]) / str(row["commit"])
    before: Path = pair / "before" / str(row["file"])
    after: Path = pair / "after" / str(row["file"])
    print(f"row {arguments.row} of {len(rows)}")
    print(f"advisory   {row['ghsa_id']}  {row['cve_id']}  https://github.com/advisories/{row['ghsa_id']}")
    print(f"weakness   {row['queried_cwes']}  (all CWEs on the advisory: {', '.join(advisory['cwes'])})")
    print(f"summary    {advisory['summary']}")
    print(f"package    {', '.join(advisory['packages'])}")
    print(f"fix commit {commit['url']}")
    print(f"file       {row['file']}")
    print(f"before     {before}")
    print(f"after      {after}")
    # Prefer the VS Code executable itself: on this machine `code` on PATH is
    # another editor's shim, and a `.cmd` shim can fail silently from here.
    vscode = Path.home() / "AppData/Local/Programs/Microsoft VS Code/Code.exe"
    code = str(vscode) if vscode.is_file() else shutil.which("code")
    if not arguments.no_diff and code is not None:
        print("opening the side-by-side diff in VS Code ...", flush=True)
        # Popen, not run: the editor stays open while the adjudicator works.
        subprocess.Popen([code, "--diff", str(before), str(after)])  # noqa: S603  # nosec B603
    elif not arguments.no_diff:
        print("VS Code's `code` command was not found; open the two files above yourself.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
