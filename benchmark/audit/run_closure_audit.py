"""Reproduce the 2026-09 pilot audit without rerunning or rewriting the pilot."""

import argparse
import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from benchmark.canonical_json_sha256 import canonical_json_sha256
from benchmark.compute_proportion import compute_proportion
from benchmark.engine_content_hash import engine_content_hash

from .probe_frozen_patch_test import probe_frozen_patch_test
from .validate_git_pin import validate_git_pin
from .validate_rq6_observation_set import validate_rq6_observation_set


def main() -> int:
    """Write a separate, explicitly post-hoc audit; exit 1 for open gates."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = args.repository_root.resolve(strict=True)
    anchor = "2d123aac303f449ffdf71faacc0321a43a3565f2"
    names = (
        "results/pilot-analysis.json",
        "results/rq12-adversarial-observations.jsonl",
        "results/rq3-owasp-observations.jsonl",
        "rq5-preregistration.json",
        "rq5-patch-manifest.json",
        "results/rq5-patch-results.json",
        "rq6-preregistration.json",
        "rq6-performance-manifest.json",
        "results/rq6-performance-observations.jsonl",
        "results/rq6-performance-results.json",
    )
    files: dict[str, dict[str, Any]] = {}
    documents: dict[str, Any] = {}
    for name in names:
        relative = f"docs/benchmarks/{name}"
        raw = (root / relative).read_bytes()
        files[relative] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        if name.endswith(".json"):
            document = json.loads(raw)
            for key in (
                "analysis_payload_sha256",
                "result_payload_sha256",
                "registration_payload_sha256",
                "manifest_payload_sha256",
            ):
                if key in document:
                    payload = {k: v for k, v in document.items() if k != key}
                    if canonical_json_sha256(payload) != document[key]:
                        raise ValueError(f"Invalid canonical payload hash: {relative}")
            documents[name] = document
        else:
            documents[name] = [
                json.loads(line) for line in raw.splitlines() if line.strip()
            ]
    # An immutable historical commit is the anchor, not a fresh hash of a possibly
    # edited result. Missing history or changed data aborts this audit.
    validate_git_pin(root, anchor, files)
    rq5 = documents["rq5-preregistration.json"]
    rq6 = documents["rq6-preregistration.json"]
    manifest5 = documents["rq5-patch-manifest.json"]
    manifest6 = documents["rq6-performance-manifest.json"]
    pin_recovery: list[dict[str, Any]] = []
    for field, declared, recovered in (
        (
            "rq5.corpus_commit",
            rq5["corpus_commit"],
            "1fab7afbe07374a644dd4ea28b87855621c6148f",
        ),
        (
            "rq6.runner_commit",
            rq6["runner_commit"],
            "02872712549d909eff771525af5f87ea91461774",
        ),
    ):
        try:
            validate_git_pin(root, declared)
            declared_valid = True
        except ValueError:
            declared_valid = False
        if field == "rq5.corpus_commit":
            pinned_files = {
                f"benchmark/datasets/rq5-patch/{sample['sample_id']}/{item['path']}": item
                for sample in manifest5["samples"]
                for item in sample["files"]
            }
        else:
            relative = "benchmark/run_rq6_performance.py"
            pinned_files = {relative: rq6["implementation"][relative]}
        validate_git_pin(root, recovered, pinned_files)
        pin_recovery.append(
            {
                "field": field,
                "recorded_commit": declared,
                "recorded_commit_exists": declared_valid,
                "recovered_commit": recovered,
                "all_recorded_blobs_match_recovered_commit": True,
                "recovery_is_post_hoc_not_original_preregistration": True,
            }
        )
    controls: dict[str, dict[str, bool]] = {}
    for sample in manifest5["samples"]:
        path = (
            root
            / "benchmark/datasets/rq5-patch"
            / sample["sample_id"]
            / "tests/test_greeting.py"
        )
        controls[sample["sample_id"]] = probe_frozen_patch_test(path.read_bytes())
        if not all(controls[sample["sample_id"]].values()):
            raise ValueError("The historical negative control did not reproduce.")
    performance = validate_rq6_observation_set(
        documents["results/rq6-performance-observations.jsonl"],
        manifest6["projects"],
        manifest6["runs_per_project"],
    )
    for registration in (rq5, rq6):
        for relative, expected in registration["implementation"].items():
            raw = (root / relative).read_bytes()
            if (
                len(raw) != expected["bytes"]
                or hashlib.sha256(raw).hexdigest() != expected["sha256"]
            ):
                raise ValueError(f"Registered implementation changed: {relative}")
    digest, count = engine_content_hash(str(root))
    if digest != rq5["engine"]["engine_content_sha256"]:
        raise ValueError("Frozen engine content changed.")
    report = {
        "schema_version": "aegis.benchmark-posthoc-audit/1.0.0",
        "audit_date": "2026-09-03",
        "status": "OPEN",
        "role": "Post-hoc audit; not a new preregistration, approval, or scored experiment.",
        "historical_anchor_commit": anchor,
        "historical_artifacts_unchanged": files,
        "engine": {"content_sha256": digest, "file_count": count},
        "git_pin_recovery": pin_recovery,
        "rq5_negative_controls": controls,
        "rq5_functional_correctness_metric": {
            "value": None,
            "reason": "The three frozen test suites pass even with the application absent or broken.",
            "historical_runner_pass_count": documents["results/rq5-patch-results.json"][
                "counts"
            ]["functionally_qualified_proposals"],
            "historical_runner_pass_denominator": documents[
                "results/rq5-patch-results.json"
            ]["counts"]["security_verified_proposals"],
            "functional_adequacy_established": False,
            "final_write_authorized": False,
        },
        "rq6_retained_observation_validation": performance,
        "rq6_claim_boundary": [
            "Thirty retained timing observations, descriptive only; runner pin corrected after execution.",
            "Source size is a manifest inventory, not a retained per-run discovered-file count.",
            "Per-run image ID, signature verification and memory-method provenance were not retained.",
            "The old runner checks sources once before preflight, not before each scored run.",
            "The old resume path does not validate run membership or registration context before Docker.",
        ],
        "posthoc_descriptive_intervals": {
            name: asdict(compute_proportion(name, numerator, denominator))
            for name, numerator, denominator in (
                ("boundary_abstention", 81, 81),
                ("public_boundary_abstention", 73, 73),
                ("semantic_determinism", 182, 182),
                ("raw_byte_determinism", 0, 182),
                ("intraprocedural_stratum_detection", 0, 35),
                ("interprocedural_stratum_detection", 4, 15),
                ("in_scope_boundary_stratum_detection", 2, 15),
            )
        },
        "remaining_gates": [
            "Correct the next protocol/corpus scope through explicit human review; do not relabel the scored data silently.",
            "Preregister a separately versioned RQ5 corpus with meaningful tests and negative controls, then rerun qualification.",
            "Require exact human approval before any final patch application.",
            "Before another RQ6 experiment, version the runner to validate full provenance and resume state before Docker.",
        ],
    }
    report["audit_payload_sha256"] = canonical_json_sha256(report)
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.output is not None:
        # Never replace an existing audit or one of the frozen result files.
        with args.output.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    print(text)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
