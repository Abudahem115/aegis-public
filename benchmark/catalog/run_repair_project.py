"""Copy one catalog repair project to a fresh folder and walk it through --fix.

    python -m benchmark.catalog.run_repair_project --catalog C:\\aegis-catalog             random project
    python -m benchmark.catalog.run_repair_project --catalog C:\\aegis-catalog cwe89       random, one family
    python -m benchmark.catalog.run_repair_project --catalog C:\\aegis-catalog cwe89\\02-fstring-in-the-call

The repair writes into the project, so the catalog copy is never touched: each
run gets a new folder under <catalog>\\work. The project's expected ending is
printed only after the walk, beside what actually happened, and the approval
phrase is typed by the person at the keyboard as in real use.
"""

import argparse
import random
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmark.catalog.run_repair_project")
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("choice", nargs="?", help="a family such as cwe89, or family\\project; random when omitted")
    arguments = parser.parse_args()
    variants = arguments.catalog / "repair-variants"
    projects = sorted(folder for folder in variants.glob("*/*") if (folder / "app.py").is_file())
    choice = (arguments.choice or "").replace("/", "\\").strip("\\").lower()
    matches = [
        folder for folder in projects
        if not choice
        or folder.parent.name.lower() == choice
        or f"{folder.parent.name}\\{folder.name}".lower() == choice
    ]
    if not matches:
        print(f"no repair project matches {arguments.choice!r}; families: "
              + ", ".join(sorted({folder.parent.name for folder in projects})), file=sys.stderr)
        return 2
    picked = random.choice(matches)  # noqa: S311  # nosec B311 - choosing a demo project, not a secret
    work = arguments.catalog / "work" / f"{time.strftime('%Y%m%d-%H%M%S')}-{picked.parent.name}-{picked.name}"
    shutil.copytree(picked, work)
    source = (picked / "app.py").read_text(encoding="utf-8")
    expected = re.search(r"Expected: (.*?)\.\"\"\"", source)
    print(f"Picked {picked.parent.name}\\{picked.name}")
    print(f"Working copy {work}  (the catalog copy stays unchanged)")
    print("--- app.py before the repair")
    print(re.sub(r"\A\"\"\".*?\"\"\"\n+", "", source, flags=re.S))
    sys.stdout.flush()
    completed = subprocess.run(  # noqa: S603  # nosec B603
        [sys.executable, "-m", "local.cli", "scan", str(work), "--rule-policy", "development", "--fix"],
        cwd=REPO,
        check=False,
    )
    print("--- app.py after the walk")
    print(re.sub(r"\A\"\"\".*?\"\"\"\n+", "", (work / "app.py").read_text(encoding="utf-8"), flags=re.S))
    print("--- revealed")
    print(f"expected ending    {expected.group(1) if expected else 'not stated'}")
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
