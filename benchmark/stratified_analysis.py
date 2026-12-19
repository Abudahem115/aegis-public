"""Report the metric table per stratum, and refuse to over-claim on thin ones.

A stratum can be empty of the very samples a metric is defined over. The v1
pilot's headline "0% intraprocedural detection" came from a stratum whose
every sample sat outside the modeled scope: the denominator was real but the
question was never asked of anything the engine models. So every stratum here
carries its own estimability, and a metric with no denominator is reported as
undefined rather than as zero.

Intervals are marginal, one stratum at a time. They are not simultaneous
across strata and carry no multiplicity correction, so they must not be read
as significance tests between strata.
"""

from typing import Any

from .compute_metrics import compute_metrics
from .estimability import estimability
from .observation import Observation
from .outcome import OutcomeCell
from .refuse_unless_fully_adjudicated import (
    refuse_unless_fully_adjudicated,
)
from .render_proportion import render_proportion
from .score_samples import score_samples
from .scored_sample import ScoredSample

INTERVAL_INTERPRETATION = (
    "Each interval is marginal for its own stratum at 95%. They are not "
    "simultaneous across strata and no multiplicity correction is applied, "
    "so a difference between two strata is not a tested difference."
)

_VULNERABLE_CELLS = (
    OutcomeCell.TRUE_POSITIVE,
    OutcomeCell.FALSE_ASSURANCE,
    OutcomeCell.VULNERABLE_ABSTENTION,
)
_SAFE_CELLS = (
    OutcomeCell.FALSE_POSITIVE,
    OutcomeCell.TRUE_NEGATIVE,
    OutcomeCell.SAFE_ABSTENTION,
)


def stratified_analysis(
    observations: list[Observation],
    adjudications: dict[str, dict[str, Any]],
    strata: dict[str, dict[str, str]],
) -> dict[str, Any]:
    """Return per-stratum metrics for every axis in `strata`.

    `strata` maps each sample id to that sample's value on each axis, for
    example {"AEGIS-V2-...": {"dimension": "dataflow",
    "sink_placement": "function_body"}}.
    """

    refuse_unless_fully_adjudicated(observations, adjudications)
    scored = score_samples(observations, adjudications)
    _refuse_unless_every_sample_is_placed(scored, strata)

    axis_names: set[str] = set()
    for assignment in strata.values():
        axis_names.update(assignment)

    axes: dict[str, dict[str, Any]] = {}
    warnings: list[dict[str, str]] = []
    for axis in sorted(axis_names):
        groups: dict[str, list[ScoredSample]] = {}
        for sample in scored:
            value = strata[sample.sample_id].get(axis)
            if value is None:
                continue
            groups.setdefault(value, []).append(sample)
        axes[axis] = {
            value: _summarize(members)
            for value, members in sorted(groups.items())
        }
        for value, summary in sorted(axes[axis].items()):
            warnings.extend(
                {"axis": axis, "stratum": value, "warning": text}
                for text in summary["estimability"]["warnings"]
            )

    return {
        "overall": _summarize(scored),
        "axes": axes,
        "coverage_warnings": warnings,
        "interval_interpretation": INTERVAL_INTERPRETATION,
    }


def _summarize(members: list[ScoredSample]) -> dict[str, Any]:
    """Return one stratum's counts, metrics, and what it cannot estimate."""

    cells = [sample.cell for sample in members if sample.cell is not None]
    attempted = sum(sample.run_count for sample in members)
    failed = sum(sample.failed_run_count for sample in members)
    metrics = compute_metrics(
        cells, failed_runs=failed, attempted_runs=attempted
    )
    vulnerable = sum(cells.count(cell) for cell in _VULNERABLE_CELLS)
    safe = sum(cells.count(cell) for cell in _SAFE_CELLS)
    return {
        "sample_count": len(members),
        "scored_sample_count": len(cells),
        "unscored_sample_count": len(members) - len(cells),
        "in_scope_sample_count": vulnerable + safe,
        "vulnerable_sample_count": vulnerable,
        "safe_sample_count": safe,
        "boundary_sample_count": cells.count(OutcomeCell.OUT_OF_SCOPE),
        "attempted_run_count": attempted,
        "failed_run_count": failed,
        "outcome_cells": {
            cell.value: cells.count(cell)
            for cell in OutcomeCell
            if cells.count(cell)
        },
        "metrics": {name: render_proportion(value) for name, value in metrics.items()},
        "estimability": estimability(vulnerable, safe).as_dict(),
    }


def _refuse_unless_every_sample_is_placed(
    scored: list[ScoredSample], strata: dict[str, dict[str, str]]
) -> None:
    """A silently unplaced sample would shrink a stratum without saying so."""

    unplaced = sorted(
        sample.sample_id for sample in scored if sample.sample_id not in strata
    )
    if unplaced:
        raise ValueError(
            f"{len(unplaced)} scored sample(s) have no stratum assignment; "
            f"they would vanish from every axis. First: {unplaced[0]}"
        )
