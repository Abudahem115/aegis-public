"""Build the demonstration catalog on this machine.

    python -m benchmark.catalog.build_demo_catalog --dataset-root <BenchmarkPython> --out C:\\aegis-catalog

Layout, one project folder per sample so `aegis scan <folder>` analyzes exactly
that sample, the way it was measured:

    <out>/
      README.md            what the catalog is, and how to pick a sample
      index.json           every sample: family, source, ground truth, recorded result
      pick.cmd             pick a random sample and scan it
      fix.cmd              copy a random repair project and walk it through --fix
      aegis.cmd            run aegis from this folder with the engine that built it
      COMMANDS-AR.md       the demonstration commands, in Arabic
      CWE-22-path-traversal/
        README.md          counts for this family
        vulnerable/<sample>/<file>.py
        safe/<sample>/<file>.py
      ...
      repair/              one tested project per repair family, for the full --fix walk
      repair-variants/     five tested projects per repairable family

Sources:

- OWASP BenchmarkPython at the pinned commit, six families (672 samples). Its
  files are GPL-3.0 and are copied from the local checkout into <out>, never
  into this repository. The recorded result is the per-sample record committed
  in docs/benchmarks/baseline/aegis-dev-owasp-2026-09-13.json.
- The project's own regression cases, benchmark/datasets/top10-unmeasured, for
  CWE-259, 427, 457, 772 and 125 (53 cases). No independent benchmark exists for
  these; their recorded result is computed here with the same development
  policy, and the catalog labels them as author-written.

The builder refuses a dataset checkout at any other commit, because the
recorded results belong to that commit.
"""

import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from local.cli.cli_development_project_verification_config import (
    cli_development_project_verification_config,
)
from local.cli.create_default_language_registry import create_default_language_registry

PINNED_COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
REPO = Path(__file__).resolve().parents[2]
OWASP_FAMILIES = {
    "pathtraver": ("CWE-22", "path-traversal"),
    "cmdi": ("CWE-78", "command-injection"),
    "xss": ("CWE-79", "cross-site-scripting"),
    "sqli": ("CWE-89", "sql-injection"),
    "codeinj": ("CWE-94", "code-injection"),
    "weakrand": ("CWE-330", "weak-randomness"),
}
OWN_FAMILIES = {
    "125": ("CWE-125", "out-of-bounds-read"),
    "259": ("CWE-259", "hard-coded-credential"),
    "427": ("CWE-427", "import-search-path"),
    "457": ("CWE-457", "uninitialized-read"),
    "772": ("CWE-772", "resource-not-released"),
}
REPAIR_DEMOS = (
    "repair-cwe78", "repair-cwe94", "repair-cwe330", "repair-cwe79", "repair-cwe89",
    "repair-cwe772", "repair-cwe457", "repair-cwe427",
)
PICKER = """@echo off
rem Pick a random sample from this catalog and scan it with AEGis.
rem   pick.cmd                 any family
rem   pick.cmd CWE-89          one family
set CATALOG=%~dp0
cd /d "{repo}"
"{python}" -m benchmark.catalog.pick_random_sample --catalog "%CATALOG%." %*
"""
FORWARDER = """@echo off
rem Run `aegis` from this folder with the engine checkout that built the catalog.
call "{repo}\\aegis.cmd" %*
exit /b %ERRORLEVEL%
"""
FIX_PICKER = """@echo off
rem Copy a repair project to a fresh folder and walk it through scan, repair, tests and approval.
rem   fix.cmd                              any project
rem   fix.cmd cwe772                       one family
rem   fix.cmd cwe89\\02-fstring-in-the-call  one project
set CATALOG=%~dp0
cd /d "{repo}"
"{python}" -m benchmark.catalog.run_repair_project --catalog "%CATALOG%." %*
"""


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmark.catalog.build_demo_catalog")
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    arguments = parser.parse_args()
    root = arguments.dataset_root.resolve(strict=True)
    git = shutil.which("git")
    if git is None:
        print("git is required to check the dataset commit", file=sys.stderr)
        return 2
    commit = subprocess.run(  # noqa: S603  # nosec B603
        [git, "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True, timeout=60
    ).stdout.strip()
    if commit != PINNED_COMMIT:
        print(f"dataset is at {commit}, not the pinned {PINNED_COMMIT}", file=sys.stderr)
        return 2
    out = arguments.out.resolve()
    if out.exists() and any(out.iterdir()):
        print(f"{out} is not empty; choose an empty or new folder", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)

    recorded = json.loads((REPO / "docs/benchmarks/baseline/aegis-dev-owasp-2026-09-13.json").read_text(encoding="utf-8"))
    by_name = {item["sample_id"].split("-")[-1]: item for item in recorded["samples"]}
    entries: list[dict[str, Any]] = []
    with open(root / "expectedresults-0.1.csv", encoding="utf-8") as handle:
        rows = list(csv.reader(handle))[1:]
    for name, category, real, _cwe, *_ in rows:
        name, category = name.strip(), category.strip()
        if category not in OWASP_FAMILIES:
            continue
        cwe, slug = OWASP_FAMILIES[category]
        truth = "vulnerable" if real.strip() == "true" else "safe"
        source = root / "testcode" / f"{name}.py"
        folder = out / f"{cwe}-{slug}" / truth / name
        folder.mkdir(parents=True)
        shutil.copy2(source, folder / source.name)
        record = by_name[name]
        entries.append(_entry(name, cwe, slug, truth, "OWASP BenchmarkPython (external, GPL-3.0)", folder, out, bool(record["reported"]), record["source_sha256"]))

    config = cli_development_project_verification_config()
    registry = create_default_language_registry()
    own = REPO / "benchmark/datasets/top10-unmeasured"
    with open(own / "expectedresults.csv", encoding="utf-8") as handle:
        rows = [row for row in csv.reader(handle) if row and not row[0].startswith("#")]
    for name, cwe_number, real, *_ in rows:
        cwe, slug = OWN_FAMILIES[cwe_number.strip()]
        truth = "vulnerable" if real.strip() == "true" else "safe"
        source = own / "testcode" / f"{name.strip()}.py"
        payload = source.read_bytes()
        text = payload.decode("utf-8")
        snapshot = FileSnapshot(
            path=source.name, content=payload, size_bytes=len(payload),
            non_empty_line_count=len([line for line in text.splitlines() if line.strip()]),
            sha256=hashlib.sha256(payload).hexdigest(),
        )
        module = create_project_module(snapshot, source.name, LanguageId.PYTHON, registry)
        result = PythonProjectVerifier(config).analyze(((snapshot, module),))
        findings = result.verification_result.findings if result.verification_result is not None else ()
        reported = any(finding.cwe_id == cwe for finding in findings)
        folder = out / f"{cwe}-{slug}" / truth / name.strip()
        folder.mkdir(parents=True)
        shutil.copy2(source, folder / source.name)
        entries.append(_entry(name.strip(), cwe, slug, truth, "AEGis regression case (author-written)", folder, out, reported, snapshot.sha256))

    for demo in REPAIR_DEMOS:
        shutil.copytree(REPO / "docs/demo" / demo, out / "repair" / demo)
    # Five tested projects per repairable family, each stating its expected end.
    shutil.copytree(REPO / "docs/demo/repair-variants", out / "repair-variants")

    (out / "index.json").write_text(json.dumps({"dataset_commit": commit, "samples": entries}, indent=1) + "\n", encoding="utf-8")
    families: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        families.setdefault(entry["family"], []).append(entry)
    table = ["| Family | Source | Vulnerable | Safe | Recorded: vulnerable reported | Recorded: safe reported |", "|---|---|---:|---:|---:|---:|"]
    for family, items in sorted(families.items(), key=lambda item: int(item[0].split("-")[1])):
        vulnerable = [item for item in items if item["ground_truth"] == "vulnerable"]
        safe = [item for item in items if item["ground_truth"] == "safe"]
        table.append(
            f"| {family} | {items[0]['source'].split(' (')[0]} | {len(vulnerable)} | {len(safe)} | "
            f"{sum(item['recorded_reported'] for item in vulnerable)} | {sum(item['recorded_reported'] for item in safe)} |"
        )
        (out / f"{family}-{items[0]['slug']}" / "README.md").write_text(
            f"# {family} ({items[0]['slug']})\n\nSource: {items[0]['source']}\n\n"
            f"- vulnerable samples: {len(vulnerable)}, recorded as reported: {sum(item['recorded_reported'] for item in vulnerable)}\n"
            f"- safe samples: {len(safe)}, recorded as reported: {sum(item['recorded_reported'] for item in safe)}\n\n"
            "Each sample is its own folder; scan one with\n\n"
            "    aegis scan <folder> --rule-policy development\n",
            encoding="utf-8",
        )
    (out / "README.md").write_text(_readme(table, len(entries)), encoding="utf-8")
    (out / "pick.cmd").write_text(PICKER.format(repo=REPO, python=sys.executable), encoding="utf-8")
    (out / "aegis.cmd").write_text(FORWARDER.format(repo=REPO), encoding="utf-8")
    shutil.copy2(REPO / "docs/demo/demo-commands-ar.md", out / "COMMANDS-AR.md")
    (out / "fix.cmd").write_text(FIX_PICKER.format(repo=REPO, python=sys.executable), encoding="utf-8")
    print(f"catalog written to {out}: {len(entries)} samples in {len(families)} families, {len(REPAIR_DEMOS)} repair projects, "
          f"{len(list((out / 'repair-variants').glob('*/*')))} repair variants")
    return 0


def _entry(name: str, cwe: str, slug: str, truth: str, source: str, folder: Path, out: Path, reported: bool, sha256: str) -> dict[str, Any]:
    if truth == "vulnerable":
        cell = "true positive" if reported else "false negative"
    else:
        cell = "false positive" if reported else "true negative"
    return {
        "sample": name, "family": cwe, "slug": slug, "ground_truth": truth, "source": source,
        "folder": folder.relative_to(out).as_posix(), "recorded_reported": reported, "recorded_cell": cell, "source_sha256": sha256,
    }


def _readme(table: list[str], total: int) -> str:
    return "\n".join(
        [
            "# AEGis demonstration catalog",
            "",
            f"{total} samples, one folder each, with the ground truth and the result AEGis is recorded to give.",
            "This is a demonstration aid, not an evaluation dataset: every result here was already measured.",
            "",
            *table,
            "",
            "## Pick a sample at random",
            "",
            "    pick.cmd              any family",
            "    pick.cmd CWE-89       one family",
            "",
            "The picker shows the sample, scans it live, then reveals the ground truth and the recorded",
            "result, and says whether the live scan matched. Misses are included on purpose.",
            "",
            "## Full repair walk",
            "",
            "The samples above have no unit tests, so `--fix` stops before functional tests. The projects",
            "under `repair/` carry tests and go through every step:",
            "",
            "    aegis scan repair\\repair-cwe78 --rule-policy development --fix",
            "",
            "CWE-78, CWE-457 and CWE-427 end VERIFIED. CWE-330, CWE-79, CWE-89 and CWE-772 end on the",
            "labelled partial-coverage route. CWE-94 stops at functional tests on purpose: the only repair",
            "removes the finding and breaks the program.",
            "",
            "`repair-variants/` holds five tested projects for each of CWE-78, 330, 79, 89, 772, 457 and 427:",
            "four that reach the end and one the tool refuses honestly. Each `app.py` states its expected end.",
            "",
            "    fix.cmd                 copy a random project to work\\ and walk it through --fix",
            "    fix.cmd cwe772          a random project from one family",
            "",
        ]
    )


if __name__ == "__main__":
    raise SystemExit(main())
