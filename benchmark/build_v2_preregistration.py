"""Bind every input of the v2 experiment by digest, then close it.

Anything not hash-linked here can be edited after results are seen without
leaving a trace, which is the failure preregistration exists to prevent. So
the engine, the frozen corpus, the human review, the declared exclusion
amendment, the analysis plan and the analysis code are all pinned, and the
record refuses to close while anything is unresolved.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

from .build_preregistration import HARNESS_MODULES
from .engine_content_hash import engine_content_hash
from .project_estimability import project_estimability

SCHEMA_VERSION = "aegis.rq12-v2-preregistration/1.0.0"
RUNS_PER_SAMPLE = 5

FROZEN_ENGINE_COMMIT = "944f882daec28cff63864e5b1f977b3076a74d7c"
FROZEN_ENGINE_CONTENT_SHA256 = (
    "080a1224efae77e1cdd0ff89170273cd448c891c2113cdd8a1faa4a32b84ccaa"
)
FROZEN_IMAGE_ID = (
    "sha256:a7121711a8b54008ce9132aebda9a260868ecb1546fb4ce4b7581362ad7da037"
)

PINNED_DOCUMENTS = (
    "docs/benchmarks/rq12-v2-manifest.json",
    "docs/benchmarks/rq12-v2-exclusions.json",
    "docs/benchmarks/rq12-v2-analysis-plan.md",
    "outputs/rq12-v2-review-20260903/terminal.review.json",
    "outputs/rq12-v2-review-20260903/curator-key.DO-NOT-REVIEW.json",
)

REPORTED_AXES = (
    "dimension",
    "sink_placement",
    "surface_topology",
    "composition_context",
    "base_id",
)


class PreregistrationRefused(Exception):
    """Raised when the experiment cannot be closed for execution."""


def _digest(root: Path, relative: str) -> dict[str, Any]:
    path = root / relative
    payload = path.read_bytes()
    return {
        "path": relative,
        "present": path.exists(),
        "bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }


def build_v2_preregistration(root: Path) -> dict[str, Any]:
    """Return the closed record, or refuse to close it."""

    manifest = json.loads(
        (root / "docs/benchmarks/rq12-v2-manifest.json").read_text("utf-8")
    )
    exclusions = json.loads(
        (root / "docs/benchmarks/rq12-v2-exclusions.json").read_text("utf-8")
    )

    problems: list[str] = []
    if not manifest.get("frozen"):
        problems.append("the corpus is not frozen")
    if manifest.get("aegis_executed_against_corpus"):
        problems.append("AEGis has already been run against this corpus")
    if not exclusions.get("declared_before_any_scored_execution"):
        problems.append(
            "the exclusion amendment does not declare that it precedes execution"
        )
    digest, file_count = engine_content_hash(str(root))
    if digest != FROZEN_ENGINE_CONTENT_SHA256:
        problems.append("the engine content hash does not match the signed candidate")

    scored = [s for s in manifest["samples"] if s.get("scored")]
    excluded = [s for s in manifest["samples"] if not s.get("scored")]
    if len(scored) != exclusions["scored_sample_count"]:
        problems.append("scored sample count disagrees with the amendment")
    if len(excluded) != exclusions["excluded_sample_count"]:
        problems.append("excluded sample count disagrees with the amendment")
    if problems:
        raise PreregistrationRefused("; ".join(problems))

    samples = {s["sample_id"]: s for s in scored}
    adjudications = {
        s["sample_id"]: {
            "security_ground_truth": s["adjudicated_security_ground_truth"],
            "scope_status": s["adjudicated_scope_status"],
        }
        for s in scored
    }
    projection = project_estimability(samples, adjudications, REPORTED_AXES)

    record = {
        "schema_version": SCHEMA_VERSION,
        "created_date": "2026-09-04",
        "status": "CLOSED_FOR_EXECUTION",
        "engine": {
            "commit": FROZEN_ENGINE_COMMIT,
            "content_sha256": digest,
            "file_count": file_count,
            "image_id": FROZEN_IMAGE_ID,
        },
        "corpus": {
            "sample_count": manifest["sample_count"],
            "scored_sample_count": len(scored),
            "excluded_sample_count": len(excluded),
            "executed_sample_count": manifest["sample_count"],
            "runs_per_sample": RUNS_PER_SAMPLE,
            "planned_execution_count": manifest["sample_count"] * RUNS_PER_SAMPLE,
        },
        "excluded_samples": [
            {
                "review_id": s["review_id"],
                "sample_id": s["sample_id"],
                "reason_source": exclusions["amendment_id"],
            }
            for s in sorted(excluded, key=lambda s: s["sample_id"])
        ],
        "documents": {
            relative: _digest(root, relative) for relative in PINNED_DOCUMENTS
        },
        "harness_modules": {
            name: _digest(root, name) for name in HARNESS_MODULES
        },
        "reported_axes": list(REPORTED_AXES),
        "declared_unanswerable": projection["unanswerable_strata"],
        "estimability_projection": projection["axes"],
        "claim_boundaries": [
            "Outcomes are counted once per sample after a five-run rollup; "
            "five repetitions are not five samples.",
            "Intervals are marginal per stratum, not simultaneous, with no "
            "multiplicity correction, so a gap between strata is not a tested "
            "difference.",
            "A metric with a zero denominator is undefined, never zero.",
            "The false-assurance rate keeps a one-sided upper bound.",
            "Excluded samples are executed but not scored, and their recorded "
            "judgements and exclusion reasons are immutable from this point.",
        ],
    }
    record["registration_payload_sha256"] = hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return record
