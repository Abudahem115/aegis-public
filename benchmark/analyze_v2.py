"""Score the v2 experiment exactly as its closed preregistration declared.

Ground truth is read from the frozen manifest, which the shared guard already
verifies against the reviewer's own record, so scoring cannot consult a
proposal or a judgement an agent wrote. The four declared exclusions are
executed and observed but not scored, and they are named in the output rather
than silently absent.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

from .analyze import analyze
from .observation import Observation
from .observation_serialization import observation_from_dict
from .project_estimability import project_estimability
from .stratified_analysis import stratified_analysis

RESULTS_SCHEMA_VERSION = "aegis.rq12-v2-results/1.0.0"
MANIFEST_PATH = "docs/benchmarks/rq12-v2-manifest.json"
PREREGISTRATION_PATH = "docs/benchmarks/rq12-v2-preregistration.json"
OBSERVATIONS_PATH = "docs/benchmarks/results/rq12-v2-observations.jsonl"

REPORTED_AXES = (
    "dimension",
    "sink_placement",
    "surface_topology",
    "composition_context",
    "base_id",
)


class AnalysisRefused(Exception):
    """Raised when the run does not match what was registered."""


def load_v2_observations(path: Path) -> list[Observation]:
    """Return every recorded observation, refusing a malformed line."""

    observations: list[Observation] = []
    for number, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            payload: Any = json.loads(line)
        except json.JSONDecodeError as error:
            raise AnalysisRefused(
                f"{path} line {number} is not valid JSON"
            ) from error
        observations.append(observation_from_dict(payload))
    return observations


def analyze_v2(root: Path) -> dict[str, Any]:
    """Return the full v2 result payload, or refuse to report one."""

    manifest = json.loads((root / MANIFEST_PATH).read_text("utf-8"))
    record = json.loads((root / PREREGISTRATION_PATH).read_text("utf-8"))
    if not manifest.get("frozen"):
        raise AnalysisRefused("the corpus is not frozen")
    if record.get("status") != "CLOSED_FOR_EXECUTION":
        raise AnalysisRefused("the preregistration is not closed")

    observations = load_v2_observations(root / OBSERVATIONS_PATH)
    runs_per_sample = int(record["corpus"]["runs_per_sample"])
    expected = int(record["corpus"]["planned_execution_count"])
    if len(observations) != expected:
        raise AnalysisRefused(
            f"{len(observations)} observations recorded but the registration "
            f"planned {expected}; an incomplete run is an abort, not a subset"
        )

    scored = [s for s in manifest["samples"] if s.get("scored")]
    excluded = [s for s in manifest["samples"] if not s.get("scored")]
    scored_ids = {s["sample_id"] for s in scored}

    adjudications = {
        s["sample_id"]: {
            "adjudication_status": "APPROVED",
            "reviewer": s["adjudicated_by"],
            "review_date": s["adjudicated_date"],
            "security_ground_truth": s["adjudicated_security_ground_truth"],
            "scope_status": s["adjudicated_scope_status"],
        }
        for s in scored
    }
    strata = {
        s["sample_id"]: {axis: str(s[axis]) for axis in REPORTED_AXES}
        for s in scored
    }
    scored_observations = [
        o for o in observations if o.sample_id in scored_ids
    ]

    aggregate = analyze(scored_observations, adjudications)
    stratified = stratified_analysis(
        scored_observations, adjudications, strata
    )
    projection = project_estimability(
        {s["sample_id"]: s for s in scored}, adjudications, REPORTED_AXES
    )

    payload: dict[str, Any] = {
        "schema_version": RESULTS_SCHEMA_VERSION,
        "generated_date": "2026-09-04",
        "registration_payload_sha256": record["registration_payload_sha256"],
        "identity": {
            "engine": record["engine"],
            "manifest_sha256": hashlib.sha256(
                (root / MANIFEST_PATH).read_bytes()
            ).hexdigest(),
            "observations_sha256": hashlib.sha256(
                (root / OBSERVATIONS_PATH).read_bytes()
            ).hexdigest(),
        },
        "corpus": {
            "executed_sample_count": len(manifest["samples"]),
            "scored_sample_count": len(scored),
            "excluded_sample_count": len(excluded),
            "runs_per_sample": runs_per_sample,
            "observation_count": len(observations),
            "scored_observation_count": len(scored_observations),
        },
        "excluded_samples": [
            {
                "sample_id": s["sample_id"],
                "review_id": s["review_id"],
                "recorded_security_ground_truth": s[
                    "adjudicated_security_ground_truth"
                ],
                "recorded_scope_status": s["adjudicated_scope_status"],
                "blinding_attestation": s["blinding_attestation"],
                "note": (
                    "Executed and observed, deliberately not scored, under the "
                    "exclusion amendment declared before execution."
                ),
            }
            for s in sorted(excluded, key=lambda s: s["sample_id"])
        ],
        "aggregate": aggregate,
        "stratified": stratified,
        "declared_unanswerable": projection["unanswerable_strata"],
        "claim_boundaries": record["claim_boundaries"],
    }
    payload["result_payload_sha256"] = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return payload
