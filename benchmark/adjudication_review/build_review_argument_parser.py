"""Build the private human-adjudication command grammar."""

import argparse
from datetime import date


def build_review_argument_parser() -> argparse.ArgumentParser:
    """Return the private benchmark-review argument parser."""

    parser = argparse.ArgumentParser(
        prog="python -m benchmark.adjudication_review",
        description=(
            "Review benchmark source without displaying AEGis output or proposed labels."
        ),
    )
    parser.add_argument(
        "action",
        nargs="?",
        choices=("review", "status", "finalize"),
        default="review",
        help="review samples, show progress, or synchronize completed reviews",
    )
    parser.add_argument(
        "--reviewer",
        help="human reviewer's exact recorded name (required for review)",
    )
    parser.add_argument(
        "--review-date",
        default=date.today().isoformat(),
        help="ISO review date YYYY-MM-DD (default: today)",
    )
    parser.add_argument(
        "--external-root",
        help="OWASP BenchmarkPython checkout root, required for external samples",
    )
    parser.add_argument(
        "--sample-id",
        help="review or revise one exact sample instead of resuming the first pending row",
    )
    return parser
