"""Execute the scored v2 experiment: 162 samples, five runs each.

Every sample is executed, including the four excluded from scoring, so the
record is complete and the exclusion is applied at analysis time rather than
by quietly not running them. Resumable: an interrupted run continues from the
observations already written.
"""

import io
import json
import pathlib
import time
from contextlib import redirect_stderr, redirect_stdout

from benchmark.load_v2_scored_run_registration import (
    load_v2_scored_run_registration,
)
from benchmark.observation import Observation, RunContext
from benchmark.observation_serialization import observation_to_dict
from benchmark.pilot_candidate import PILOT_CANDIDATE
from benchmark.run_pilot import DETERMINISM_RUN_COUNT, load_observations
from benchmark.run_sample import run_sample
from local.cli.main import main

REPO = pathlib.Path("C:/Projects/aegis-workspace")
BUNDLE = "C:/Users/abood/aegis-releases/aegis-scan-engine-0.3.0-944f882-release"
MANIFEST = "docs/benchmarks/rq12-v2-manifest.json"
DATASET = REPO / "benchmark/datasets/rq12-v2-surface-forms"
OBSERVATIONS = REPO / "docs/benchmarks/results/rq12-v2-observations.jsonl"
PROTOCOL_VERSION = "0.3.0-v2"


def invoke(arguments: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(arguments)
    return int(code), out.getvalue(), err.getvalue()


def main_run() -> int:
    record = json.loads((REPO / "docs/benchmarks/rq12-v2-preregistration.json").read_text("utf-8"))
    context = RunContext(
        engine_commit=record["engine"]["commit"],
        engine_content_sha256=record["engine"]["content_sha256"],
        image_id=record["engine"]["image_id"],
        signature_bundle_sha256=PILOT_CANDIDATE.signature_bundle_sha256,
        public_key_sha256=PILOT_CANDIDATE.public_key_sha256,
        dataset_commit=record.get("dataset_commit", ""),
        harness_commit=record.get("harness_commit", ""),
        protocol_version=PROTOCOL_VERSION,
    )
    manifest = load_v2_scored_run_registration(REPO, MANIFEST, context)
    samples = [str(s["sample_id"]) for s in manifest["samples"]]
    total = len(samples) * DETERMINISM_RUN_COUNT

    OBSERVATIONS.parent.mkdir(parents=True, exist_ok=True)
    completed = {
        (o.sample_id, o.run_index) for o in load_observations(OBSERVATIONS)
    }
    print(f"=== v2 scored run: {len(samples)} samples x {DETERMINISM_RUN_COUNT} "
          f"= {total} executions ===", flush=True)
    if completed:
        print(f"resuming: {len(completed)} already recorded", flush=True)

    started = time.monotonic()
    executed = 0
    for sample_id in samples:
        for run_index in range(1, DETERMINISM_RUN_COUNT + 1):
            if (sample_id, run_index) in completed:
                continue
            observation: Observation = run_sample(
                sample_id,
                DATASET / sample_id,
                run_index,
                context,
                invoke_scan=invoke,
                source_root=str(REPO),
                signature_bundle_path=BUNDLE + "/engine-image.sigstore.json",
                public_key_path=BUNDLE + "/cosign.pub",
                manifest_relative_path=MANIFEST,
                dataset_root=DATASET,
                load_registration=load_v2_scored_run_registration,
            )
            with OBSERVATIONS.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(
                    json.dumps(
                        observation_to_dict(observation),
                        sort_keys=True,
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            executed += 1
            done = len(completed) + executed
            if done % 25 == 0 or done == 1:
                elapsed = time.monotonic() - started
                rate = executed / elapsed if elapsed else 0
                left = (total - done) / rate if rate else 0
                print(f"  [{done}/{total}] {sample_id} run {run_index} "
                      f"| {elapsed/60:.1f}m elapsed | ~{left/60:.1f}m left",
                      flush=True)
    print(json.dumps({
        "sample_count": len(samples),
        "runs_per_sample": DETERMINISM_RUN_COUNT,
        "expected_runs": total,
        "executed_runs": executed,
        "resumed_runs": len(completed),
        "observations_path": str(OBSERVATIONS),
        "wall_minutes": round((time.monotonic() - started) / 60, 1),
    }, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main_run())
