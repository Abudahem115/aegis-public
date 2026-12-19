"""Turn observations plus adjudicated truth into the protocol metric report.

Scoring reads the reviewer verdict, never the proposal. An unresolved
adjudication is an experiment abort, not a sample exclusion: dropping
unreviewed samples and reporting the rest would produce metrics that look
complete over a corpus that was never fully reviewed.

Security outcomes are counted once per sample. Memory and tool failures are
counted per run.
"""

from typing import Any

from .compute_metrics import compute_metrics
from .harmonic_f1 import harmonic_f1
from .memory_summary import memory_summary
from .observation import Observation
from .outcome import OutcomeCell
from .refuse_unless_fully_adjudicated import refuse_unless_fully_adjudicated
from .render_proportion import render_proportion
from .score_samples import score_samples


def analyze(
    observations: list[Observation], adjudications: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Return the full analysis over per-sample outcomes and per-run facts."""

    refuse_unless_fully_adjudicated(observations, adjudications)

    scored = score_samples(observations, adjudications)

    cells: list[OutcomeCell] = []
    unscored: list[dict[str, str]] = []
    memory: dict[str, Any] = {}
    attempted_runs = 0
    failed_runs = 0
    boundary_correct = 0
    boundary_total = 0

    for sample in scored:
        attempted_runs += sample.run_count
        failed_runs += sample.failed_run_count
        memory[sample.sample_id] = _render_memory(list(sample.peaks))
        if sample.cell is None:
            unscored.append(
                {
                    "sample_id": sample.sample_id,
                    "reason": sample.unscored_reason or "no single outcome",
                }
            )
            continue
        if sample.is_boundary:
            boundary_total += 1
            boundary_correct += int(sample.abstained_correctly_at_the_boundary)
        cells.append(sample.cell)

    metrics = compute_metrics(
        cells, failed_runs=failed_runs, attempted_runs=attempted_runs
    )
    return {
        "scored_sample_count": len(cells),
        "unscored_samples": unscored,
        "attempted_run_count": attempted_runs,
        "failed_run_count": failed_runs,
        "outcome_cells": {
            cell.value: cells.count(cell)
            for cell in OutcomeCell
            if cells.count(cell)
        },
        "metrics": {name: render_proportion(value) for name, value in metrics.items()},
        "end_to_end_f1": harmonic_f1(
            metrics["precision"], metrics["detection_recall"]
        ),
        "boundary_abstention_correct": boundary_correct,
        "boundary_abstention_total": boundary_total,
        "memory": memory,
    }


def _render_memory(values: list[int | None]) -> dict[str, Any]:
    summary = memory_summary(values)
    return {
        "median_bytes": summary.median_bytes,
        "minimum_bytes": summary.minimum_bytes,
        "maximum_bytes": summary.maximum_bytes,
        "spread_ratio": summary.spread_ratio,
        "suspected_artefacts": list(summary.suspected_artefacts),
        "measured_run_count": summary.measured_run_count,
        "unavailable_run_count": summary.unavailable_run_count,
        "observations": list(summary.observations),
    }
