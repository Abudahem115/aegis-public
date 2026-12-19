"""Reject changed inputs and guessed Git pins before execution."""

from pathlib import Path
from typing import Any

from benchmark.audit.validate_git_pin import validate_git_pin
from benchmark.canonical_json_sha256 import canonical_json_sha256

from .create_measurement_manifest import create_measurement_manifest


def validate_measurement_manifest(
    root: Path, manifest: dict[str, Any], *, verify_git: bool = True
) -> None:
    """Verify identity and file-set completeness, including false-versus-zero."""
    expected = create_measurement_manifest(root, manifest["implementation_commit"])
    if canonical_json_sha256(manifest) != canonical_json_sha256(expected):
        raise ValueError("Measurement manifest or bound input/runtime drifted.")
    if verify_git:
        validate_git_pin(root, manifest["implementation_commit"], manifest["files"])
        corpus_files = {
            key: value
            for key, value in manifest["files"].items()
            if key.startswith("benchmark/datasets/rq5-patch-v2/")
        }
        validate_git_pin(root, manifest["corpus_commit"], corpus_files)
        validate_git_pin(root, manifest["engine_commit"])
