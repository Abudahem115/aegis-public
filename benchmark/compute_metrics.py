"""Compute the protocol's metric table from classified outcome cells."""

from collections import Counter

from .compute_proportion import compute_proportion
from .outcome import OutcomeCell
from .proportion import Proportion


def compute_metrics(
    cells: list[OutcomeCell],
    *,
    failed_runs: int = 0,
    attempted_runs: int = 0,
) -> dict[str, Proportion]:
    """Return every proportion the protocol names, each with its interval.

    Security cells are per sample. The tool failure rate is per run,
    because it is defined over executions and a sample is executed five
    times.
    """

    counts = Counter(cells)
    tp = counts[OutcomeCell.TRUE_POSITIVE]
    fp = counts[OutcomeCell.FALSE_POSITIVE]
    tn = counts[OutcomeCell.TRUE_NEGATIVE]
    fa = counts[OutcomeCell.FALSE_ASSURANCE]
    va = counts[OutcomeCell.VULNERABLE_ABSTENTION]
    sa = counts[OutcomeCell.SAFE_ABSTENTION]

    # A tool-failure cell can only arrive here from an out-of-scope or
    # in-scope sample whose five runs all failed; the rate itself is
    # computed over runs, passed in separately.
    in_scope = tp + fp + tn + fa + va + sa
    vulnerable = tp + fa + va
    safe = fp + tn + sa
    decided = tp + fp + tn + fa

    metrics = {
        "precision": compute_proportion("precision", tp, tp + fp),
        "detection_recall": compute_proportion("detection_recall", tp, vulnerable),
        "selective_recall": compute_proportion("selective_recall", tp, tp + fa),
        "decision_coverage": compute_proportion(
            "decision_coverage", decided, in_scope
        ),
        "abstention_rate": compute_proportion(
            "abstention_rate", va + sa, in_scope
        ),
        # One-sided: RQ1 targets zero observed false assurance, and a
        # two-sided interval around k=0 would imply a lower bound nobody
        # claimed. The upper bound is the whole result.
        "false_assurance_rate": compute_proportion(
            "false_assurance_rate", fa, vulnerable, one_sided_upper=True
        ),
        "vulnerable_abstention_rate": compute_proportion(
            "vulnerable_abstention_rate", va, vulnerable
        ),
        "safe_abstention_rate": compute_proportion(
            "safe_abstention_rate", sa, safe
        ),
        "tool_failure_rate": compute_proportion(
            "tool_failure_rate", failed_runs, attempted_runs
        ),
    }
    return metrics
