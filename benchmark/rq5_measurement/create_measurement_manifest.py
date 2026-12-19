"""Freeze a development comparison without fabricating human adjudication."""

import json
import sys
from importlib.metadata import version
from pathlib import Path
from typing import Any

from benchmark.canonical_json_sha256 import canonical_json_sha256
from benchmark.engine_content_hash import engine_content_hash
from benchmark.pilot_candidate import PILOT_CANDIDATE
from benchmark.rq5.validate_instrument_draft import validate_instrument_draft

from .manifest_files import manifest_files


def create_measurement_manifest(root: Path, revision: str) -> dict[str, Any]:
    """Bind current bytes; the validator separately verifies real Git blobs."""
    draft = json.loads(
        (root / "docs/benchmarks/rq5-v2-instrument-draft.json").read_text(
            encoding="utf-8"
        )
    )
    validate_instrument_draft(root, draft)
    packages = {
        name: version(name)
        for name in ("tree-sitter", "tree-sitter-python", "z3-solver")
    }
    if sys.version_info[:2] != (3, 12) or packages != {
        "tree-sitter": "0.25.2",
        "tree-sitter-python": "0.25.0",
        "z3-solver": "5.0.0.0",
    }:
        raise ValueError("The frozen analysis runtime is unavailable.")
    engine_hash, engine_count = engine_content_hash(str(root))
    if (engine_hash, engine_count) != (PILOT_CANDIDATE.engine_content_sha256, 1168):
        raise ValueError("The frozen engine changed.")
    result: dict[str, Any] = {
        "schema_version": "aegis.rq5-development-manifest/2.0.0",
        "status": "FROZEN_DEVELOPMENT_ONLY",
        "fixtures_byte_frozen": True,
        "scored_development_runs_authorized": True,
        "human_sample_review": "NOT_RECORDED",
        "technical_reviewer": "Codex (AI-assisted technical review)",
        "academic_benchmark_closed": False,
        "final_patch_write_authorized": False,
        "implementation_commit": revision,
        "corpus_commit": "19f2474dfc15d87ebcfb6cc33285615421347a2c",
        "engine_commit": PILOT_CANDIDATE.engine_commit,
        "engine_content_sha256": engine_hash,
        "engine_file_count": engine_count,
        "analysis_isolation": "local_static_analysis_only",
        "analysis_runtime": {
            "python": sys.version,
            "platform": sys.platform,
            "packages": packages,
        },
        "functional_test_image": draft["functional_test_image"],
        "instrument_draft_payload_sha256": draft["draft_payload_sha256"],
        "sample_ids": [sample["sample_id"] for sample in draft["samples"]],
        "preview_runs_per_sample": 1,
        "proposal_limit": 100,
        "files": manifest_files(root),
    }
    result["manifest_payload_sha256"] = canonical_json_sha256(result)
    return result
