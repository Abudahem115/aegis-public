"""Pick a random catalog sample, scan it live, then reveal what was recorded.

    python -m benchmark.catalog.pick_random_sample --catalog C:\\aegis-catalog [CWE-89]

The ground truth and the recorded result are printed only after the live scan,
so what the tool says is not steered by what the audience already knows. The
last line says whether the live verdict matched the recorded one.
"""

import argparse
import json
import random
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmark.catalog.pick_random_sample")
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("family", nargs="?", help="e.g. CWE-89; any family when omitted")
    parser.add_argument("--seed", type=int)
    arguments = parser.parse_args()
    index = json.loads((arguments.catalog / "index.json").read_text(encoding="utf-8"))
    samples = [
        sample for sample in index["samples"]
        if arguments.family is None or sample["family"].lower() == arguments.family.lower()
    ]
    if not samples:
        families = sorted({sample["family"] for sample in index["samples"]})
        print(f"no samples for {arguments.family}; families: {', '.join(families)}", file=sys.stderr)
        return 2
    chooser = random.Random(arguments.seed)  # noqa: S311  # nosec B311 - choosing a demo sample, not a secret
    sample = chooser.choice(samples)
    folder = arguments.catalog / sample["folder"]
    print(f"Picked {sample['sample']}  ({sample['family']}, {sample['source']})")
    print(f"Folder {folder}")
    for file in sorted(folder.glob("*.py")):
        print(f"--- {file.name}")
        print(file.read_text(encoding="utf-8", errors="replace"))
    print("--- live scan")
    sys.stdout.flush()
    completed = subprocess.run(  # noqa: S603  # nosec B603
        [sys.executable, "-m", "local.cli", "scan", str(folder), "--rule-policy", "development"],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    print(completed.stdout)
    family_pattern = rf"(?<![A-Za-z0-9]){re.escape(sample['family'])}(?![A-Za-z0-9])"
    live_reported = re.search(family_pattern, completed.stdout) is not None
    print("--- revealed")
    print(f"ground truth       {sample['ground_truth']}")
    print(f"recorded result    {'reported' if sample['recorded_reported'] else 'not reported'}  ({sample['recorded_cell']})")
    print(f"live result        {'reported' if live_reported else 'not reported'}")
    print("matches recorded   " + ("yes" if live_reported == sample["recorded_reported"] else "NO"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
