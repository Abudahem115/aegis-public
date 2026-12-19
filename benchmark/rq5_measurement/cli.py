"""Developer-only qualification and scoring; no application/write operation."""

import argparse
import json
from pathlib import Path
from typing import Any

from .create_measurement_manifest import create_measurement_manifest
from .run_measurement import run_measurement
from .run_security_controls import run_security_controls
from .validate_measurement_manifest import validate_measurement_manifest
from .validate_security_controls import validate_security_controls


def main() -> int:
    """Create exclusive evidence outputs; never replace previous experiments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "check", "qualify", "measure"))
    parser.add_argument("--revision")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--controls", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = Path.cwd().resolve(strict=True)
    if args.output is not None and args.output.exists():
        raise FileExistsError("Evidence output already exists; refusing replacement.")
    report: dict[str, Any]
    if args.action == "prepare":
        if args.revision is None:
            parser.error("--revision requires an actual committed instrument")
        report = create_measurement_manifest(root, args.revision)
        validate_measurement_manifest(root, report)
    else:
        if args.manifest is None:
            parser.error("--manifest is required")
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        validate_measurement_manifest(root, manifest)
        if args.action == "check":
            report = {
                "status": "VALID_FROZEN_DEVELOPMENT_ONLY",
                "manifest_payload_sha256": manifest["manifest_payload_sha256"],
            }
        elif args.action == "qualify":
            report = run_security_controls(root, manifest)
        else:
            if args.controls is None or args.output is None:
                parser.error(
                    "measure requires --controls and --output for retained events"
                )
            controls = json.loads(args.controls.read_text(encoding="utf-8"))
            validate_security_controls(manifest, controls)
            events_path = args.output.with_suffix(".events.jsonl")
            # Exclusive creation rejects a prior interrupted attempt before Docker.
            with events_path.open("x", encoding="utf-8", newline="\n") as events:
                report = run_measurement(root, manifest, controls, events)
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.output is not None:
        with args.output.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    print(text)
    return int(
        report["status"]
        in {"CONTROLS_NOT_PASSED", "DEVELOPMENT_MEASUREMENT_INCOMPLETE"}
    )


if __name__ == "__main__":
    raise SystemExit(main())
