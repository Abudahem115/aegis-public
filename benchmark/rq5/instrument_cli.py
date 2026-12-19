"""Developer-only preparation and control runs; deliberately no scoring command."""

import argparse
import json
from pathlib import Path
from typing import Any

from .build_instrument_draft import build_instrument_draft
from .run_instrument_controls import run_instrument_controls
from .validate_instrument_draft import validate_instrument_draft


def main() -> int:
    """Prepare, verify, or qualify a draft without touching frozen evidence."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "check", "run-controls"))
    parser.add_argument("--repository-root", type=Path, default=Path.cwd())
    parser.add_argument("--draft", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = args.repository_root.resolve(strict=True)
    if args.output is not None and args.output.exists():
        raise FileExistsError(
            "Output already exists; frozen or previous evidence must not be overwritten."
        )
    report: dict[str, Any]
    if args.action == "prepare":
        report = build_instrument_draft(root)
    else:
        if args.draft is None:
            parser.error("--draft is required for check and run-controls")
        draft = json.loads(args.draft.read_text(encoding="utf-8"))
        validate_instrument_draft(root, draft)
        report = (
            run_instrument_controls(root, draft)
            if args.action == "run-controls"
            else {
                "status": "DRAFT_VALID_NOT_SCORED",
                "draft_payload_sha256": draft["draft_payload_sha256"],
            }
        )
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.output is not None:
        with args.output.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    print(text)
    return 1 if report["status"] == "CONTROLS_NOT_PASSED" else 0


if __name__ == "__main__":
    raise SystemExit(main())
