"""Private packet preparation, confirmed human recording and read-only checks."""

import csv
import json
from collections.abc import Sequence
from pathlib import Path

from .build_review_parser import build_review_parser
from .check_review_submission import check_review_submission
from .load_persisted_review_bundle import load_persisted_review_bundle
from .load_terminal_state import load_terminal_state
from .run_terminal_review import run_terminal_review
from .terminal_state_path import terminal_state_path
from .terminal_text import terminal_text
from .validate_terminal_state import validate_terminal_state
from .write_review_bundle import write_review_bundle


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_review_parser()
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[2]
    try:
        if args.action == "review":
            return run_terminal_review(
                root,
                Path(args.state),
                reviewer=args.reviewer,
                review_date=args.review_date,
                review_id=args.review_id,
            )
        if args.action == "status":
            target = terminal_state_path(root, Path(args.state))
            packet, _ = load_persisted_review_bundle(root, target.parent)
            state, _ = load_terminal_state(packet, target)
            result = validate_terminal_state(packet, state)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result["complete"] else 1
        if args.action == "prepare":
            packet_id = write_review_bundle(root, root / args.output)
            print(
                f"Prepared blank packet {packet_id}. Human review pending; no experiment authorized."
            )
            return 0
        result = check_review_submission(root, root / args.bundle, root / args.csv)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["complete"] else 1
    except (OSError, ValueError, TypeError, RecursionError, csv.Error) as exc:
        print(terminal_text(f"Review refused: {exc}"))
        return 2
