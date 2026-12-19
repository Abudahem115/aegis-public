"""Execute the scored pilot over both registered manifests."""

import io
import json
import pathlib
import sys
import time
from contextlib import redirect_stderr, redirect_stdout

from benchmark.observation import RunContext
from benchmark.pilot_candidate import PILOT_CANDIDATE
from benchmark.run_pilot import run_pilot
from local.cli.main import main

REPO = pathlib.Path("C:/Projects/aegis-workspace")
BUNDLE = "C:/Users/abood/aegis-releases/aegis-scan-engine-0.3.0-944f882-release"
RESULTS = REPO / "docs/benchmarks/results"
JOBS = (
    ("docs/benchmarks/rq12-adversarial-manifest.json",
     "benchmark/datasets/rq12-adversarial", "rq12-adversarial-observations.jsonl"),
    ("docs/benchmarks/rq3-owasp-out-of-scope-manifest.json",
     "C:/Users/abood/AppData/Local/Temp/aegis-rq3-owasp-f1291485",
     "rq3-owasp-observations.jsonl"),
)


def invoke(arguments: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(arguments)
    return int(code), out.getvalue(), err.getvalue()


def context(dataset_commit: str) -> RunContext:
    prereg = json.loads((REPO / "docs/benchmarks/preregistration.json").read_text("utf-8"))
    return RunContext(
        engine_commit=PILOT_CANDIDATE.engine_commit,
        engine_content_sha256=PILOT_CANDIDATE.engine_content_sha256,
        image_id=PILOT_CANDIDATE.image_id,
        signature_bundle_sha256=PILOT_CANDIDATE.signature_bundle_sha256,
        public_key_sha256=PILOT_CANDIDATE.public_key_sha256,
        dataset_commit=dataset_commit,
        harness_commit=str(prereg["harness_commit"]),
        protocol_version="0.2.0-pilot",
    )


started = time.monotonic()
for manifest_rel, dataset_rel, out_name in JOBS:
    manifest = json.loads((REPO / manifest_rel).read_text("utf-8"))
    total = manifest["sample_count"] * 5

    def progress(sample_id: str, run_index: int, executed: int) -> None:
        if executed % 25 == 0 or executed == 1:
            elapsed = time.monotonic() - started
            rate = executed / elapsed if elapsed else 0
            remaining = (total - executed) / rate if rate else 0
            print(f"  [{executed}/{total}] {sample_id} run {run_index} "
                  f"| {elapsed/60:.1f}m elapsed | ~{remaining/60:.1f}m left",
                  flush=True)

    print(f"=== {manifest_rel} : {manifest['sample_count']} samples x 5 ===", flush=True)
    summary = run_pilot(
        manifest_rel,
        dataset_root=REPO / dataset_rel,
        observations_path=RESULTS / out_name,
        invoke_scan=invoke,
        context=context(str(manifest["dataset_commit"])),
        repository_root=REPO,
        signature_bundle_path=BUNDLE + "/engine-image.sigstore.json",
        public_key_path=BUNDLE + "/cosign.pub",
    )
    print(json.dumps(summary, indent=2), flush=True)
print(f"TOTAL WALL: {(time.monotonic()-started)/60:.1f} min", flush=True)
