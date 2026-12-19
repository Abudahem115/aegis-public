"""Build the single preregistration record that freezes G4.

One document binds every input by digest: the engine and its image, both
manifests, the adjudicated ground truth, the exclusion rules, and the harness
and analysis code itself. Anything not hash-linked here can be edited after
results are seen without leaving a trace, which is the failure preregistration
exists to prevent.

Building this record is not the same as closing G4. It refuses to declare
closure while any adjudication is outstanding.
"""

import hashlib
import json
import re
from pathlib import Path
from typing import Any, cast

from .git_material_matches_commit import git_material_matches_commit
from .pilot_candidate import PILOT_CANDIDATE

PREREGISTRATION_SCHEMA_VERSION = "aegis.benchmark-preregistration/1.1.0"
DETERMINISM_RUNS_PER_SAMPLE = 5

# Every module whose behaviour can change a reported number.
HARNESS_MODULES: tuple[str, ...] = (
    "benchmark/analyze.py",
    "benchmark/binomial_confidence_interval.py",
    "benchmark/build_observation.py",
    "benchmark/build_preregistration.py",
    "benchmark/classify_outcome.py",
    "benchmark/compute_metrics.py",
    "benchmark/compute_proportion.py",
    "benchmark/determinism_result.py",
    "benchmark/engine_content_hash.py",
    "benchmark/estimability.py",
    "benchmark/experiment_abort_error.py",
    "benchmark/failure_reasons.py",
    "benchmark/git_material_matches_commit.py",
    "benchmark/harmonic_f1.py",
    "benchmark/load_adjudications.py",
    "benchmark/load_scored_run_registration.py",
    "benchmark/memory_summary.py",
    "benchmark/observation.py",
    "benchmark/observation_serialization.py",
    "benchmark/outcome.py",
    "benchmark/project_estimability.py",
    "benchmark/proportion.py",
    "benchmark/refuse_unless_fully_adjudicated.py",
    "benchmark/render_proportion.py",
    "benchmark/rollup_sample.py",
    "benchmark/run_pilot.py",
    "benchmark/run_sample.py",
    "benchmark/run_smoke_test.py",
    "benchmark/score_samples.py",
    "benchmark/scored_sample.py",
    "benchmark/semantic_projection.py",
    "benchmark/stratified_analysis.py",
    "benchmark/validate_experiment_preconditions.py",
    "benchmark/validate_observation.py",
    "benchmark/validate_report_schema.py",
    "benchmark/validate_sample_identity.py",
    "benchmark/verify_engine_identity.py",
)
GOVERNANCE_DOCUMENTS: tuple[str, ...] = (
    "docs/benchmarks/benchmark-protocol-v1.md",
    "docs/benchmarks/exclusion-rules.md",
    "docs/benchmarks/dataset-owasp-benchmarkpython-pin.md",
)
MANIFESTS: tuple[str, ...] = (
    "docs/benchmarks/rq12-adversarial-manifest.json",
    "docs/benchmarks/rq3-owasp-out-of-scope-manifest.json",
)
GROUND_TRUTH: tuple[str, ...] = (
    "docs/benchmarks/adjudication-packet.json",
    "docs/benchmarks/adjudication/reviewer-sheet-external-owasp.csv",
    "docs/benchmarks/adjudication/reviewer-sheet-synthetic.csv",
)


def build_preregistration(
    repository_root: Path, *, harness_commit: str
) -> dict[str, Any]:
    """Return the record, marking G4 closed only when nothing is outstanding."""

    manifests = {
        name: _manifest_record(repository_root / name) for name in MANIFESTS
    }
    harness_modules = {
        name: _file_record(repository_root / name) for name in HARNESS_MODULES
    }
    governance_documents = {
        name: _file_record(repository_root / name)
        for name in GOVERNANCE_DOCUMENTS
    }
    ground_truth = {
        name: _file_record(repository_root / name) for name in GROUND_TRUTH
    }
    outstanding = _outstanding_adjudications(repository_root)
    frozen = all(
        _is_frozen(repository_root / name) for name in MANIFESTS
    )
    hash_links_complete = all(
        bool(record.get("present"))
        for group in (
            harness_modules,
            governance_documents,
            manifests,
            ground_truth,
        )
        for record in group.values()
    )
    harness_commit_verified = git_material_matches_commit(
        repository_root, harness_commit, HARNESS_MODULES
    )
    dataset_commits_complete = all(
        re.fullmatch(r"[0-9a-f]{40}", str(record.get("dataset_commit")))
        is not None
        for record in manifests.values()
    )
    closure_problems: list[str] = []
    if not hash_links_complete:
        closure_problems.append("one or more hash-linked inputs are missing")
    if not harness_commit_verified:
        closure_problems.append(
            "harness_commit is invalid or does not contain the recorded harness"
        )
    if not dataset_commits_complete:
        closure_problems.append(
            "one or more manifests lack a valid frozen dataset commit"
        )
    if not frozen:
        closure_problems.append("one or more manifests are not frozen")
    if outstanding:
        closure_problems.append(
            f"{len(outstanding)} sample(s) lack complete human adjudication"
        )
    closed = not closure_problems
    return {
        "schema_version": PREREGISTRATION_SCHEMA_VERSION,
        "engine": {
            "engine_commit": PILOT_CANDIDATE.engine_commit,
            "engine_content_sha256": PILOT_CANDIDATE.engine_content_sha256,
            "engine_file_count": PILOT_CANDIDATE.engine_file_count,
            "image_id": PILOT_CANDIDATE.image_id,
            "signature_bundle_sha256": PILOT_CANDIDATE.signature_bundle_sha256,
            "public_key_sha256": PILOT_CANDIDATE.public_key_sha256,
            "protocol_version": PILOT_CANDIDATE.protocol_version,
        },
        "harness_commit": harness_commit,
        "harness_modules": harness_modules,
        "harness_commit_verified": harness_commit_verified,
        "governance_documents": governance_documents,
        "manifests": manifests,
        "ground_truth": ground_truth,
        "hash_links_complete": hash_links_complete,
        "dataset_commits_complete": dataset_commits_complete,
        "counts": {
            "samples": sum(
                _sample_count(repository_root / name) for name in MANIFESTS
            ),
            "runs_per_sample": DETERMINISM_RUNS_PER_SAMPLE,
            "planned_scored_runs": sum(
                _sample_count(repository_root / name) for name in MANIFESTS
            )
            * DETERMINISM_RUNS_PER_SAMPLE,
        },
        "manifests_frozen": frozen,
        "outstanding_adjudications": len(outstanding),
        "outstanding_sample_ids": outstanding[:20],
        "closure_problem_count": len(closure_problems),
        "closure_problems": closure_problems,
        "g4_status": "CLOSED" if closed else "OPEN",
        "g4_blocking_reason": None if closed else "; ".join(closure_problems),
    }


def _file_record(path: Path) -> dict[str, Any]:
    """Return the digest and size of one hash-linked input."""

    try:
        payload = path.read_bytes()
    except OSError:
        return {"sha256": None, "bytes": None, "present": False}
    return {
        "sha256": hashlib.sha256(payload).hexdigest(),
        "bytes": len(payload),
        "present": True,
    }


def _manifest_record(path: Path) -> dict[str, Any]:
    """Bind one manifest's bytes to the exact dataset revision it describes."""

    record = _file_record(path)
    record["dataset_commit"] = _load(path).get("dataset_commit")
    return record


def _load(path: Path) -> dict[str, Any]:
    try:
        decoded: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return cast("dict[str, Any]", decoded) if isinstance(decoded, dict) else {}


def _sample_count(path: Path) -> int:
    samples = cast("list[Any]", _load(path).get("samples") or [])
    return len(samples)


def _is_frozen(path: Path) -> bool:
    return bool(_load(path).get("frozen"))


def _outstanding_adjudications(repository_root: Path) -> list[str]:
    """Return every sample id without complete, consistent human ground truth."""

    pending: set[str] = set()
    manifest_samples: dict[str, dict[str, Any]] = {}
    for name in MANIFESTS:
        samples = cast(
            "list[dict[str, Any]]",
            _load(repository_root / name).get("samples") or [],
        )
        for sample in samples:
            sample_id = str(sample.get("sample_id"))
            if not sample_id or sample_id in manifest_samples:
                pending.add(sample_id or "<missing-sample-id>")
                continue
            manifest_samples[sample_id] = sample
            if (
                sample.get("adjudication_status") != "APPROVED"
                or not sample.get("adjudicated_by")
                or not sample.get("adjudicated_date")
                or sample.get("adjudicated_label")
                not in {"vulnerable", "safe", "out_of_scope"}
            ):
                pending.add(sample_id)

    packet = _load(repository_root / "docs/benchmarks/adjudication-packet.json")
    raw_packet_samples = (
        cast("list[Any]", packet.get("external_samples") or [])
        + cast("list[Any]", packet.get("synthetic_samples") or [])
    )
    packet_samples: dict[str, dict[str, Any]] = {}
    for raw in raw_packet_samples:
        if not isinstance(raw, dict):
            pending.add("<malformed-ground-truth-row>")
            continue
        row = cast("dict[str, Any]", raw)
        sample_id = str(row.get("sample_id"))
        if not sample_id or sample_id in packet_samples:
            pending.add(sample_id or "<missing-ground-truth-id>")
            continue
        packet_samples[sample_id] = row

    for sample_id in sorted(set(manifest_samples) | set(packet_samples)):
        sample = manifest_samples.get(sample_id)
        row = packet_samples.get(sample_id)
        if sample is None or row is None:
            pending.add(sample_id)
            continue
        security_truth = row.get("reviewer_security_ground_truth")
        scope_status = row.get("reviewer_scope_status")
        expected_behavior = row.get("reviewer_expected_behavior")
        expected_label = (
            "out_of_scope" if scope_status == "out_of_scope" else security_truth
        )
        if (
            row.get("adjudication_status") != "APPROVED"
            or not row.get("reviewer")
            or not row.get("review_date")
            or security_truth not in {"vulnerable", "safe"}
            or scope_status not in {"in_scope", "out_of_scope"}
            or expected_behavior
            not in {
                "findings_detected",
                "no_findings_detected",
                "inconclusive",
            }
            or sample.get("adjudicated_label") != expected_label
            or sample.get("adjudicated_by") != row.get("reviewer")
            or sample.get("adjudicated_date") != row.get("review_date")
        ):
            pending.add(sample_id)
    return sorted(pending)
