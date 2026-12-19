"""Say what a corpus can answer before it is run, not after.

The v1 pilot was executed, analysed and reported before anyone noticed that
its headline stratum could not answer the question it was built for. That is
avoidable: the composition of every stratum is known from the adjudicated
labels alone, so the limits of the design can be stated in the preregistration
instead of discovered in the results.

This reads adjudicated scope and truth. It never reads an AEGis verdict, and
it cannot: no run exists when it is used for its purpose.
"""

from collections import Counter, defaultdict
from typing import Any

from .estimability import Estimability, estimability


def project_estimability(
    samples: dict[str, dict[str, Any]],
    adjudications: dict[str, dict[str, Any]],
    axes: tuple[str, ...],
) -> dict[str, Any]:
    """Return, per axis and stratum, what the adjudicated corpus can support.

    `samples` maps sample id to its manifest record, `adjudications` to the
    reviewer's record with `scope_status` and `security_ground_truth`.
    """

    missing = sorted(set(samples) - set(adjudications))
    if missing:
        raise ValueError(
            f"{len(missing)} sample(s) have no adjudication; a projection over "
            f"a partly reviewed corpus would understate nothing and overstate "
            f"everything. First: {missing[0]}"
        )

    projection: dict[str, Any] = {}
    for axis in axes:
        strata: dict[str, Counter[str]] = defaultdict(Counter)
        for sample_id, record in samples.items():
            verdict = adjudications[sample_id]
            counts = strata[str(record[axis])]
            counts["samples"] += 1
            if verdict["scope_status"] != "in_scope":
                continue
            counts["vulnerable" if verdict["security_ground_truth"] == "vulnerable" else "safe"] += 1
        projection[axis] = {
            name: _render(counts, estimability(counts["vulnerable"], counts["safe"]))
            for name, counts in sorted(strata.items())
        }
    return {
        "axes": projection,
        "unanswerable_strata": _unanswerable(projection),
    }


def _render(counts: Counter[str], verdict: Estimability) -> dict[str, Any]:
    return {
        "sample_count": counts["samples"],
        "in_scope_sample_count": verdict.in_scope_count,
        "vulnerable_sample_count": verdict.vulnerable_count,
        "safe_sample_count": verdict.safe_count,
        **verdict.as_dict(),
    }


def _unanswerable(projection: dict[str, Any]) -> list[dict[str, str]]:
    """Name every stratum that cannot support a detection claim at all."""

    flagged: list[dict[str, str]] = []
    for axis, strata in sorted(projection.items()):
        for name, summary in sorted(strata.items()):
            if summary["in_scope_sample_count"] == 0:
                flagged.append(
                    {
                        "axis": axis,
                        "stratum": name,
                        "reason": (
                            f"all {summary['sample_count']} samples are outside "
                            "the modeled scope, so this stratum measures the "
                            "declared boundary rather than the property it was "
                            "designed to vary"
                        ),
                    }
                )
    return flagged
