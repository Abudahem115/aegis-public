"""Decide whether a development candidate improved on the frozen baseline.

RQ1 is the claim this project exists to defend, so recall is subordinate to
it: a candidate that finds more vulnerabilities while returning even one
confident "no findings" on a vulnerable sample is a regression, however much
recall it gained. That rule is enforced here rather than left to whoever
writes the summary.

Certification is tracked beside recall. The baseline issued zero confident
no-findings verdicts on any in-scope sample, so its zero false assurance was
structurally unavailable to violate. A candidate that recovers detection while
still never certifying a safe sample has fixed half the problem, and the
report says which half.

The baseline is read from the frozen result record and is never recomputed or
adjusted to fit a candidate.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

BASELINE_RESULTS_PATH = "docs/benchmarks/results/rq12-v2-results.json"
FROZEN_MANIFEST_PATH = "docs/benchmarks/rq12-v2-manifest.json"

IMPROVEMENT = "IMPROVEMENT"
REGRESSION = "REGRESSION"
NO_CHANGE = "NO_MEASURED_CHANGE"


class ComparisonRefused(Exception):
    """Raised when the two runs are not comparable."""


def _metric(payload: dict[str, Any], name: str) -> dict[str, Any]:
    metric: dict[str, Any] = payload["aggregate"]["metrics"][name]
    return metric


def compare_to_baseline(
    root: Path, candidate: dict[str, Any]
) -> dict[str, Any]:
    """Return the verdict on a candidate result payload.

    `candidate` is an analyze_v2 payload produced from the candidate's own
    observations over the same frozen corpus.
    """

    baseline = json.loads(
        (root / BASELINE_RESULTS_PATH).read_text(encoding="utf-8")
    )

    problems: list[str] = []
    frozen_manifest = hashlib.sha256(
        (root / FROZEN_MANIFEST_PATH).read_bytes()
    ).hexdigest()
    if candidate["identity"]["manifest_sha256"] != frozen_manifest:
        problems.append(
            "the candidate was not measured on the frozen corpus; a "
            "comparison across different corpora is meaningless"
        )
    if baseline["identity"]["manifest_sha256"] != frozen_manifest:
        problems.append("the frozen corpus has moved since the baseline run")
    if (
        candidate["identity"]["engine"]["content_sha256"]
        == baseline["identity"]["engine"]["content_sha256"]
    ):
        problems.append(
            "the candidate has the same engine content hash as the baseline; "
            "nothing was changed, or the wrong engine was measured"
        )
    if (
        candidate["corpus"]["scored_sample_count"]
        != baseline["corpus"]["scored_sample_count"]
    ):
        problems.append(
            "the candidate scored a different number of samples than the "
            "baseline; the exclusion set must not move between runs"
        )
    if problems:
        raise ComparisonRefused("; ".join(problems))

    baseline_fa = _metric(baseline, "false_assurance_rate")
    candidate_fa = _metric(candidate, "false_assurance_rate")
    baseline_recall = _metric(baseline, "detection_recall")
    candidate_recall = _metric(candidate, "detection_recall")
    baseline_precision = _metric(baseline, "precision")
    candidate_precision = _metric(candidate, "precision")
    baseline_true_negatives = _true_negatives(baseline)
    candidate_true_negatives = _true_negatives(candidate)

    introduced_false_assurance = (
        candidate_fa["numerator"] > baseline_fa["numerator"]
    )
    recall_delta = _delta(baseline_recall, candidate_recall)
    precision_delta = _delta(baseline_precision, candidate_precision)

    if introduced_false_assurance:
        verdict = REGRESSION
        rationale = (
            f"the candidate returned {candidate_fa['numerator']} false "
            f"assurance(s) against the baseline's {baseline_fa['numerator']}. "
            "RQ1 is the primary claim, so this is a regression regardless of "
            f"the recall change ({_format(recall_delta)})."
        )
    elif recall_delta is not None and recall_delta > 0:
        verdict = IMPROVEMENT
        rationale = (
            f"recall rose by {_format(recall_delta)} with no new false "
            "assurance."
        )
    elif recall_delta is not None and recall_delta < 0:
        verdict = REGRESSION
        rationale = f"recall fell by {_format(abs(recall_delta))}."
    else:
        verdict = NO_CHANGE
        rationale = "no measured change in recall, and no new false assurance."

    return {
        "verdict": verdict,
        "rationale": rationale,
        "primary_claim_held": not introduced_false_assurance,
        "baseline": _summary(baseline),
        "candidate": _summary(candidate),
        "deltas": {
            "detection_recall": recall_delta,
            "precision": precision_delta,
            "false_assurance_count": (
                candidate_fa["numerator"] - baseline_fa["numerator"]
            ),
            "true_negative_count": (
                candidate_true_negatives - baseline_true_negatives
            ),
        },
        "certification": {
            "baseline_true_negatives": baseline_true_negatives,
            "candidate_true_negatives": candidate_true_negatives,
            "certifies_safety": candidate_true_negatives > 0,
            "note": (
                "A true negative is a confident no-findings verdict on an "
                "in-scope safe sample. The baseline has none, so it cannot "
                "give a clean bill of health. Recovering recall without this "
                "is half the fix."
            ),
        },
        "note": (
            "Recall is compared as a point estimate over the same fixed "
            "corpus. The intervals are marginal and uncorrected, so this is "
            "a described difference, not a hypothesis test."
        ),
    }


def _true_negatives(payload: dict[str, Any]) -> int:
    """Return confident no-findings verdicts on in-scope safe samples."""

    cells: dict[str, int] = payload["aggregate"]["outcome_cells"]
    return int(cells.get("TN", 0))


def _delta(baseline: dict[str, Any], candidate: dict[str, Any]) -> float | None:
    if baseline["value"] is None or candidate["value"] is None:
        return None
    return candidate["value"] - baseline["value"]


def _format(delta: float | None) -> str:
    return "undefined" if delta is None else f"{delta * 100:+.2f} points"


def _summary(payload: dict[str, Any]) -> dict[str, Any]:
    metrics = payload["aggregate"]["metrics"]
    return {
        "engine_content_sha256": payload["identity"]["engine"][
            "content_sha256"
        ],
        "detection_recall": metrics["detection_recall"]["value"],
        "precision": metrics["precision"]["value"],
        "false_assurance_count": metrics["false_assurance_rate"]["numerator"],
        "false_assurance_upper_bound": metrics["false_assurance_rate"][
            "confidence_upper"
        ],
        "true_negatives": int(
            payload["aggregate"]["outcome_cells"].get("TN", 0)
        ),
        "scored_sample_count": payload["corpus"]["scored_sample_count"],
    }
