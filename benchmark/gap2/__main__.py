"""Run the gap-2 external measurement and print it as JSON.

    python -m benchmark.gap2 --dataset-root <BenchmarkPython checkout>

The corpus is not vendored into this repository. `--dataset-root` must point
at a checkout of OWASP BenchmarkPython; the commit the frozen adjudication
describes is pinned in `docs/benchmarks/rq3-owasp-out-of-scope-manifest.json`.

The output is a development diagnostic, not benchmark evidence. It is printed
rather than written, so that it does not accumulate into the evidence tree by
accident.
"""

import argparse
import json
from pathlib import Path

from .measure_external_source_extension import measure_external_source_extension


def main() -> int:
    """Print the frozen-versus-extended comparison for the external corpus."""

    parser = argparse.ArgumentParser(prog="python -m benchmark.gap2")
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument(
        "--samples",
        action="store_true",
        help="include the per-sample records, not only the totals",
    )
    arguments = parser.parse_args()
    result = measure_external_source_extension(
        arguments.dataset_root.resolve(strict=True)
    )
    if not arguments.samples:
        result = {key: value for key, value in result.items() if key != "samples"}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
