"""Paths and the current, explicitly pre-adjudication draft lifecycle."""

from pathlib import Path

PIN_PATH = Path("docs/benchmarks/shared-invariants.json")
FROZEN_PREREGISTRATION_PATH = Path("docs/benchmarks/preregistration.json")
HARNESS_DRIFT_PATH = Path("docs/benchmarks/harness-drift.json")
CORPUS_V2_ROOT = Path("benchmark/datasets/rq12-v2-surface-forms")
CORPUS_V2_MANIFEST_PATH = Path("docs/benchmarks/rq12-v2-manifest.json")
EXCLUSIONS_PATH = Path("docs/benchmarks/rq12-v2-exclusions.json")
REVIEW_STATE_PATH = Path("outputs/rq12-v2-review-20260903/terminal.review.json")
CURATOR_KEY_PATH = Path(
    "outputs/rq12-v2-review-20260903/curator-key.DO-NOT-REVIEW.json"
)
# Immutable pre-freeze review identity; a new revision needs a new anchor.
REVIEW_MANIFEST_SHA256 = (
    "8f46e0c2c356bde1c816f1996fc2a1c997d55e3260a3442ced308e3c21a23260"
)
PENDING_REVIEW_FIELDS = (
    "adjudicated_security_ground_truth",
    "adjudicated_scope_status",
    "adjudicated_expected_behavior",
    "adjudicated_by",
    "adjudicated_date",
    "reviewer_notes",
)
